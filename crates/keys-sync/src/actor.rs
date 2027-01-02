//! The actor: the one task that owns the core's state, and the reconcile it
//! runs after every input.
//!
//! Inputs arrive on a channel (verbs, transport events, operation results,
//! timer expiries). After each, [`Actor::reconcile`] compares what the
//! client wants with what is running and starts at most one operation per
//! vault: bind the node, open, leave or delete a document, or run a round.
//! Every step is idempotent, so a spurious reconcile costs a few cheap
//! checks. Operations run as tasks of their own and report back; each
//! carries the generation of the session it started in, and a result for an
//! older generation is discarded, so a slow open can't revive a vault that
//! was turned off meanwhile, nor a stale bind replace a newer one.
//!
//! The actor itself never waits: it makes no transport call and no call
//! into the client. Its handlers run under a panic guard; a panic is
//! reported as a node problem and the loop carries on from a reset of the
//! vault sessions, keeping what the client said.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use keys_account::fleet::{
    CopyState, DeviceId as FleetDeviceId, FleetEntry, FleetRead, FleetRecord as AccountRecord,
    FleetVault, FleetView, HeadHash, Holding, IssuedInvite, LastCopy, PersonId, ReceivedInvite,
    RecoveryChangeId, SealedRecord, SwitchIntent, VaultId as FleetVaultId, moved_off,
};
use keys_account::friendship::FriendshipPlace;
use keys_account::{AccountIdentity, OtherAccounts, Roster, VaultReaders, WriteAccess};
use keys_pairing::hybrid::KeyId;
use keys_pairing::keys::SIGNING_PUBLIC_KEY_BYTES;
use keys_pairing::verified_once::VerifiedOnce;
use keys_pairing::{AccountKeys, DeviceSyncKeys, DeviceVaultKey, FleetKey};
use tokio::sync::{OwnedMutexGuard, mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::activity::{ActivityKind, SyncActivity};
use crate::board::Board;
use crate::budget::{Budget, Rate, backoff};
use crate::config::SyncConfig;
use crate::engine::{
    IngestOutcome, KdfCostId, MirrorHeld, MirrorPoint, PersistenceTap, VaultEngine, Vouched,
};
use crate::first_copy::{self, CopyOpener, FirstCopy, FirstCopyRefused};
use crate::fleet::{
    self, AccountConfig, AccountPhase, AccountProblem, AccountStatus, DocAnswers, Fetching,
    Listing, Missed, Overflowed, ReadFailure, ReadInput, ReadOutcome, room_in,
};
use crate::foreign::{Called, Gate, Trait};
use crate::friends::{FriendReadOutcome, FriendshipRefused, PersonEnded, Tended};
use crate::host::{IdentityError, SyncHost};
use crate::ids::{AuthorId, ContentHash, DeviceId, DocId, NodeId, VaultId};
use crate::index::{IndexVault, TakePart, TakenPart};
use crate::keyfile::{HeldFactors, KeyfileKeys, SealedFactors};
use crate::password::{PasswordAsked, PasswordOf};
use crate::redact;
use crate::rekey::{RekeyOffer, RekeyVault};
use crate::round::{
    self, AdoptionSave, CommittedEpoch, IndexSays, KdfDecision, KdfVerdict, LateMerge, Line, Merge,
    ProblemKey, RoundInput, RoundMemo, RoundReport, Source, account_id,
};
use crate::service::{Removal, SyncHint, VaultSyncWanted, VerbError};
use crate::state_file::{
    self, FleetRecord, Loaded, MAX_ACCEPTED, MAX_ACCEPTED_FROM_OTHERS, MAX_ACCEPTED_OWN,
    MAX_DECLINED_ACCOUNTS, MAX_DECLINED_PER_ACCOUNT, MAX_TOMBSTONES, MAX_VAULTS, PersistedState,
    Proof, Tombstone, VaultRecord,
};
use crate::status::{
    MAX_PROBLEMS_PER_VAULT, MergeStatus, NodePhase, NodeProblem, NodeStatus, PeerPresence, Phase,
    PublishStatus, RefusalKind, SyncProblem, VaultSyncStatus, WaitReason,
};
use crate::succession::{Asked, Followed, NewDocWritten, RemovalSet, RemoveDeviceError};
use crate::switch::{SwitchOffRefused, SwitchOn};
use crate::transport::{
    DocEvent, EventSink, EventSource, NodeSecret, RoundEnd, Transport, TransportBinder,
    TransportError, TransportEvent,
};

mod claims;
mod friends;
mod indexing;
mod moving;
mod password;
mod rekey;
mod switch;
mod take_up;

use indexing::{HeldToTake, IndexReply};
use moving::{LetGo, Moving, RemovalReply};
use password::PasswordFound;
use rekey::{RekeyDoc, RekeyReply};
use switch::SwitchReply;
pub(crate) use take_up::{HeldHere, TakeUpRequest};

type Reply<R> = oneshot::Sender<Result<R, VerbError>>;

/// A bound node, and this device's keys if it has them yet.
type Binding<T> = (Arc<T>, Option<Arc<DeviceSyncKeys>>);

/// The right to hold the transport's stores, kept from before a node binds
/// until it has shut down. `None` for a node that stopped waiting for it
/// ([`NODE_HANDOVER_DEADLINE`](crate::config::NODE_HANDOVER_DEADLINE)).
/// A bind that outlasts the limit on a transport's call gives it up there,
/// while the transport may still be closing what it opened: the back-off
/// before the next bind covers that.
type StoresTurn = Option<OwnedMutexGuard<()>>;

/// A bound node with its turn at the stores.
pub(crate) struct RunningNode<T> {
    transport: Arc<T>,
    turn: StoresTurn,
    bound_at: Instant,
}

impl<T: Transport> RunningNode<T> {
    /// Shuts the node down, and only then lets the next one bind.
    async fn shut_down(self) {
        self.transport.shutdown().await;
        drop(self.turn);
    }
}

/// What a bind brings: the node, and this device's keys if it has them yet.
type NewNode<T> = (RunningNode<T>, Option<Arc<DeviceSyncKeys>>);

/// Shuts down every node that arrived behind the stop. One that comes later
/// still finds the queue closed, and its bind shuts it down.
///
/// `recv` and not `try_recv`: it alone also waits for a send that began
/// before the queue closed.
async fn shut_down_late_nodes<T: Transport>(mut inputs: mpsc::UnboundedReceiver<Input<T>>) {
    inputs.close();
    while let Some(input) = inputs.recv().await {
        if let Input::Bound {
            result: Ok((running, _)),
            ..
        } = input
        {
            tokio::spawn(running.shut_down());
        }
    }
}

/// Everything the actor can be told.
pub(crate) enum Input<T> {
    SetDesired {
        wanted: Vec<VaultSyncWanted>,
        reply: Reply<()>,
    },
    SetRoster(Arc<Roster>),
    /// The other accounts that write `vault`, and their devices.
    #[cfg(feature = "testing")]
    SetOtherAccounts {
        vault: VaultId,
        accounts: Arc<OtherAccounts>,
    },
    SetAccount {
        account: Option<Box<AccountConfig>>,
        reply: Reply<()>,
    },
    CreateFleet {
        reply: Reply<DocId>,
    },
    JoinFleet {
        ticket: String,
        reply: Reply<DocId>,
    },
    ShareFleet {
        reply: Reply<String>,
    },
    StartFriendship {
        person: PersonId,
        account: Arc<AccountKeys>,
        reply: Reply<FriendshipPlace>,
    },
    JoinFriendship {
        person: PersonId,
        account: Arc<AccountKeys>,
        place: Box<FriendshipPlace>,
        reply: Reply<FriendshipPlace>,
    },
    FriendshipArrived(Box<friends::Arrived>),
    FriendshipOpened {
        person: PersonId,
        generation: u64,
        result: Result<(), TransportError>,
    },
    FriendshipRead {
        person: PersonId,
        generation: u64,
        /// `Ok(None)` from a pass that only fetched what is served.
        result: Result<Box<Option<FriendReadOutcome>>, ReadFailure>,
    },
    TendFriendships {
        account: Arc<AccountKeys>,
        name: Option<String>,
        reply: Reply<Tended>,
    },
    EndFriendship {
        person: PersonId,
        account: Arc<AccountKeys>,
        reply: Reply<PersonEnded>,
    },
    WriteFleet {
        record: Box<AccountRecord>,
        reply: Reply<()>,
    },
    /// Moves the account to a new fleet document: removing a device, or
    /// Lost or Stolen.
    Move {
        request: Box<Asked>,
        reply: RemovalReply,
    },
    /// The user's yes to a new recovery code waiting for one.
    FollowNewRecoveryCode {
        yes: RecoveryChangeId,
        reply: oneshot::Sender<Result<(), RemoveDeviceError>>,
    },
    /// Puts a vault into the account's vault index.
    IndexVault {
        request: Box<IndexVault>,
        reply: IndexReply,
    },
    /// An index's ticket for the vault's document, or why there is none.
    IndexTicket {
        request: Box<IndexVault>,
        doc: DocId,
        fleet_vault: FleetVaultId,
        ticket: Zeroizing<String>,
        factors: Box<HeldFactors>,
        reply: IndexReply,
    },
    /// This device takes its part in the indexed vaults it holds.
    TakePart {
        request: Box<TakePart>,
        reply: Reply<TakenPart>,
    },
    /// The tickets and key factors for the held vaults, and the vaults
    /// left out for want of them.
    TakePartTickets {
        request: Box<TakePart>,
        held: Vec<HeldToTake>,
        left_out: Box<TakenPart>,
        reply: Reply<TakenPart>,
    },
    /// A vault's password changes, or its current one is asked for.
    Password {
        of: PasswordOf,
        asked: PasswordAsked,
    },
    /// What this device holds that vault with.
    PasswordHeld {
        of: PasswordOf,
        asked: PasswordAsked,
        held: Box<HeldToTake>,
    },
    /// A holding that carries no earlier claim was written for each vault,
    /// planned when its merges had been forgotten that many times.
    ClaimsDropped(Vec<(VaultId, u64)>),
    /// What the user can vouch for of a vault's move.
    RekeyOffer {
        vault: VaultId,
        vault_key: Arc<DeviceVaultKey>,
        reply: Reply<RekeyOffer>,
    },
    /// The factors sealed to this device for a re-key or a vault switched on
    /// for it.
    SealedFactors {
        request: Box<TakeUpRequest>,
        reply: Reply<SealedFactors>,
    },
    /// What this device holds the vault with, to be given a re-key's factors
    /// from.
    SealedFactorsFrom {
        request: Box<TakeUpRequest>,
        held: Box<HeldHere>,
        reply: Reply<SealedFactors>,
    },
    /// This device takes up a re-key, or a vault switched on for it.
    TakeUp {
        request: Box<TakeUpRequest>,
        reply: Reply<DocId>,
    },
    /// What this device holds the vault being taken up with.
    TakeUpFrom {
        request: Box<TakeUpRequest>,
        held: Box<HeldHere>,
        reply: Reply<DocId>,
    },
    /// Re-keys one vault on its own.
    RekeyVault {
        request: Box<RekeyVault>,
        reply: RekeyReply,
    },
    /// The document made for a vault being re-keyed, to plan with.
    RekeyVaultDoc {
        request: Box<RekeyVault>,
        made: Box<RekeyDoc<T>>,
        reply: RekeyReply,
    },
    /// Switches a vault on for another of the account's devices.
    SwitchOn {
        request: Box<SwitchOn>,
        reply: SwitchReply,
    },
    /// A switch-on's ticket for the vault's document, and what the vault
    /// opens with.
    SwitchOnTicket {
        request: Box<SwitchOn>,
        doc: DocId,
        ticket: Zeroizing<String>,
        factors: Box<HeldFactors>,
        reply: SwitchReply,
    },
    /// The vaults switched on for this device that the list doesn't name.
    SwitchedOn {
        reply: Reply<Vec<FleetVaultId>>,
    },
    /// Writes a switch intent for a vault and a device.
    WriteSwitch {
        switch: SwitchIntent,
        reply: Reply<()>,
    },
    /// The vaults the list syncs that are switched off for this device.
    SwitchedOff {
        reply: Reply<Vec<VaultId>>,
    },
    /// A removal's new document is written, or the removal failed.
    RemovalNewDoc {
        token: u64,
        node_generation: u64,
        result: Result<Box<NewDocWritten>, RemoveDeviceError>,
        reply: RemovalReply,
    },
    /// A removal's old-document records are written, or some didn't land.
    RemovalOldDoc {
        token: u64,
        node_generation: u64,
        written: Box<NewDocWritten>,
        result: Result<(), VerbError>,
        reply: RemovalReply,
    },
    /// A follow is done, or failed.
    Followed {
        token: u64,
        node_generation: u64,
        result: Result<Box<Followed>, VerbError>,
    },
    ForgetAccount {
        reply: Reply<()>,
    },
    /// The account is forgotten, or forgetting it failed part way.
    Forgotten {
        result: Result<(), VerbError>,
        reply: Reply<()>,
    },
    /// The bound node, once there is one.
    Node {
        reply: Reply<Arc<T>>,
    },
    FleetOpened {
        generation: u64,
        result: Result<(), TransportError>,
    },
    /// An entry of the fleet document arrived, perhaps after the read that
    /// asked for it ended.
    FleetEntryArrived,
    /// A fleet read, made with `key`.
    FleetRead {
        generation: u64,
        key: Arc<FleetKey>,
        result: Result<Box<ReadOutcome>, ReadFailure>,
    },
    /// This device's keys, read again (`None` if it isn't enrolled), or
    /// why they couldn't be. Each of `done` is answered once they are taken.
    DeviceKeys {
        node_generation: u64,
        device: Result<Option<Arc<DeviceSyncKeys>>, WaitReason>,
        done: Vec<Reply<()>>,
    },
    Create {
        vault: VaultId,
        reply: Reply<DocId>,
    },
    Join {
        vault: VaultId,
        ticket: String,
        reply: Reply<DocId>,
    },
    Share {
        vault: VaultId,
        reply: Reply<String>,
    },
    Remove {
        vault: VaultId,
        reply: Reply<Removal>,
    },
    Orphans {
        reply: Reply<Vec<DocId>>,
    },
    DocOf {
        vault: VaultId,
        reply: Reply<Option<DocId>>,
    },
    FirstCopy {
        vault: VaultId,
        opener: Arc<dyn CopyOpener>,
        reply: Reply<FirstCopy>,
    },
    Attach {
        vault: VaultId,
        engine: Arc<dyn VaultEngine>,
    },
    Detach {
        vault: VaultId,
    },
    Hint(SyncHint),
    Establish {
        vault: VaultId,
        doc: DocId,
        reply: Reply<()>,
    },
    Release {
        vault: VaultId,
        asked: ReleaseAsked,
        reply: Reply<Removal>,
    },
    /// A release's write finished.
    ReleaseWritten {
        vault: VaultId,
        entry: ContentHash,
        result: Result<(), VerbError>,
    },
    /// `peer` says its store holds a release whole.
    ReleaseHeld {
        vault: VaultId,
        entry: ContentHash,
        peer: NodeId,
    },
    AdoptKdf {
        vault: VaultId,
        owner: DeviceId,
        hash: ContentHash,
        /// Boxed to keep [`Input`] small.
        save: Box<AdoptionSave>,
        reply: Reply<IngestOutcome>,
    },
    AskAboutKdfAgain {
        vault: VaultId,
        owner: DeviceId,
        reply: oneshot::Sender<Result<(), VerbError>>,
    },
    DeclineKdf {
        vault: VaultId,
        owner: DeviceId,
        hash: ContentHash,
        reply: Reply<()>,
    },
    Vouched {
        vault: VaultId,
        /// The attach whose engine reported it.
        attachment: u64,
        vouched: Vouched,
        held: MirrorHeld,
    },
    Merging {
        vault: VaultId,
        generation: u64,
    },
    Bound {
        generation: u64,
        result: Result<NewNode<T>, WaitReason>,
    },
    Paired {
        vault: VaultId,
        result: Result<DocId, VerbError>,
        arrival: Arrival,
        pairing: u64,
        /// The node the create or join ran on.
        node_generation: u64,
        reply: Reply<DocId>,
    },
    /// An engine's subscription found an earlier one still running: ask
    /// again, if the engine is still the one attached.
    Retap {
        vault: VaultId,
        attachment: u64,
    },
    Done {
        vault: VaultId,
        generation: u64,
        op: Op,
    },
    Persisted(Flushed),
    Shutdown {
        reply: oneshot::Sender<()>,
    },
    #[cfg(feature = "testing")]
    Panic,
}

/// An operation's result.
pub(crate) enum Op {
    Opened(DocId, Result<(), TransportError>),
    Left,
    Dropped(Result<(), VerbError>),
    Round(DocId, Box<RoundReport>),
    /// A failed operation's pause is over: the reconcile may try again.
    RetryDue,
}

/// Starts the actor, returning its input channel.
pub(crate) fn spawn<B: TransportBinder>(
    config: SyncConfig,
    host: SyncHost,
    binder: B,
    board: Arc<Board>,
) -> mpsc::UnboundedSender<Input<B::Transport>> {
    let (tx, rx) = mpsc::unbounded_channel();
    let actor = Actor::new(config, host, Arc::new(binder), board, tx.downgrade());
    tokio::spawn(actor.run(rx));
    tx
}

enum Node<T> {
    Unbound,
    Binding {
        /// Dropped with this state, which tells a bind still waiting for its
        /// turn that nobody wants it any more.
        _wanted: oneshot::Sender<()>,
    },
    Bound {
        running: RunningNode<T>,
        /// This device's keys from its account enrolment; `None` until it
        /// is enrolled, when the node runs for the account alone and no
        /// vault document opens.
        device: Option<Arc<DeviceSyncKeys>>,
    },
    Waiting {
        reason: WaitReason,
        retry_at: Instant,
    },
    Suspended,
    ShutDown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SlotPhase {
    Off,
    Starting(DocId),
    Running(DocId),
    Waiting {
        doc: DocId,
        reason: WaitReason,
        retry_at: Instant,
    },
    NeedsPairing(DocId),
    Leaving(DocId),
    Removing(DocId),
}

#[derive(Debug, Default)]
struct Peer {
    connected: bool,
    /// It has connected since the last round started. One already running
    /// hands back a memo from before, so the next is told.
    came_back: bool,
    failures: u32,
    /// When rounds with it started failing, and the same in wall-clock ms.
    failing_since: Option<(Instant, u64)>,
}

/// One vault's session.
// Independent flags, each set and cleared by different inputs.
#[allow(clippy::struct_excessive_bools)]
struct Slot {
    generation: u64,
    phase: SlotPhase,
    /// An operation is in flight.
    busy: bool,
    /// A round is due.
    dirty: bool,
    open_attempt: u32,
    memo: RoundMemo,
    /// A first copy of the vault is being taken.
    first_copy: first_copy::InFlight,
    /// In the order raised, oldest first.
    problems: Vec<(ProblemKey, SyncProblem)>,
    peers: BTreeMap<NodeId, Peer>,
    pending_heads: u32,
    merging: bool,
    publish: PublishStatus,
    last_merged_at_ms: Option<u64>,
    removals: Vec<Reply<Removal>>,
    /// Counts of what resets the memo, so a reset that lands while a round
    /// runs is applied to the memo the round hands back.
    resets: Resets,
    /// The counts when the running round started.
    resets_at_start: Resets,
    /// A merge changed the vault (or may have) and the engine hasn't
    /// vouched for another file since.
    hold: Option<Hold>,
    /// The merges the vault file doesn't hold yet, in the order they ran. In
    /// memory only: one lost with the engine's mirror before its save must
    /// be made again, so nothing it shows is recorded until then.
    waiting: Vec<Waiting>,
    engine: Option<AttachedMirror>,
    /// The copy each device's last accepted head names, for each head whose
    /// merge the vault file holds. Kept in memory only: after a restart a
    /// round names them again ([`Actor::keep_present`]).
    merged_copies: BTreeMap<DeviceId, (u64, ContentHash)>,
    /// The latest round begun when the engine's mirror was last replaced by
    /// a file, or a file was found short of it: what it and those before it
    /// merged may not be in the file.
    void_through: Option<u64>,
    /// The documents the vault was on when a re-key's keyfile was handed over
    /// on the user's word. No copy from one ends the vault's wait from then
    /// on: it opens under the keyfile the client is replacing, so it shows
    /// nothing of whoever made the new one, whatever the account says of the
    /// document. In memory only: a client that starts again changes nothing
    /// with a keyfile it was given before.
    handed_over_on: BTreeSet<DocId>,
    /// What was last found of the vault's password here against the
    /// account's. In memory only: a client asks at each unlock.
    password: Option<PasswordFound>,
    /// How often [`Actor::forget_merged`] has run.
    forgets: u64,
    /// This device has written a holding since that claims nothing from
    /// before it.
    claims_dropped: bool,
    /// When this device next says which copies it has, while that differs
    /// from what the account reads of it ([`claims`]).
    claim_due: Option<Instant>,
    /// When it last said so by itself. In memory only, as is `claim_due`.
    claimed_at: Option<Instant>,
    /// The user's decisions on pending KDF changes, for the next round.
    decisions: Vec<KdfDecision>,
}

/// The attached engine's mirror, as the files vouched for since show it.
#[derive(Debug, Clone, Copy)]
struct AttachedMirror {
    /// The attach the waiting merges ran under.
    attachment: u64,
    /// How far the vault file holds the mirror.
    saved: Option<MirrorPoint>,
    /// Whether the engine has reported a file since it was attached.
    reported: bool,
}

/// A merge waiting for a file that holds it.
#[derive(Debug, Clone, Copy)]
struct Waiting {
    /// The document the copy came from.
    doc: DocId,
    /// A file that holds the mirror up to here holds the merge; `None` if
    /// the file held it already.
    at: Option<MirrorPoint>,
    merge: Merge,
}

/// Why nothing is published for now.
#[derive(Debug, Clone)]
struct Hold {
    /// The file the engine had vouched for when the merge began: it
    /// predates the merge, so nothing is published until the engine saves
    /// something else.
    before: ContentHash,
    /// Set while the only merge holding it timed out: the engine may never
    /// have changed anything. Once its thread says it didn't, the hold
    /// goes; once it says it did, the hold waits for its save.
    late: Option<LateMerge>,
}

/// An engine the client attached, and the file it last reported.
struct Attached {
    engine: Arc<dyn VaultEngine>,
    /// Which attach this is, so a late retry for an engine since replaced
    /// does nothing.
    attachment: u64,
    /// Set by the engine's tap as it reports, ahead of the report itself,
    /// for as long as the engine is attached: a vault removed and paired
    /// again meanwhile keeps it.
    latest_vouch: Arc<Mutex<Option<ContentHash>>>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Resets {
    unlocks: u64,
    /// Vouches and file hints: each may mean the file now on disk differs.
    file_changes: u64,
}

impl Slot {
    /// What was merged or due on the document before isn't on the one the
    /// vault moved to.
    fn forget_document(&mut self) {
        self.waiting.clear();
        self.merged_copies.clear();
        self.memo.due.clear();
    }

    /// Runs the vault, just paired, on `doc`; `moved` from another document
    /// or none. Paired on a node since replaced, the vault starts over
    /// instead: the node bound now never opened `doc`, so it opens it as
    /// any other, or the next node does.
    fn run_paired(&mut self, doc: DocId, generation: u64, moved: bool, same_node: bool) {
        self.generation = generation;
        self.busy = false;
        self.merging = false;
        self.memo = RoundMemo::default();
        if moved {
            self.forget_document();
        }
        self.peers.clear();
        self.phase = if same_node {
            SlotPhase::Running(doc)
        } else {
            SlotPhase::Off
        };
        self.dirty = true;
    }

    /// Applies what a merge that timed out did, once its thread has
    /// returned.
    fn settle_late(&mut self) {
        let Some(hold) = self.hold.as_mut() else {
            return;
        };
        let Some(late) = &hold.late else {
            return;
        };
        let changed = *late.lock().unwrap_or_else(PoisonError::into_inner);
        match changed {
            // Nothing to wait for: publish the file as it is.
            Some(false) => {
                self.hold = None;
                self.dirty = true;
            }
            // Its save is what publishes now.
            Some(true) => hold.late = None,
            None => {}
        }
    }

    fn new() -> Self {
        Self {
            generation: 0,
            phase: SlotPhase::Off,
            busy: false,
            dirty: false,
            open_attempt: 0,
            memo: RoundMemo::default(),
            first_copy: first_copy::InFlight::default(),
            problems: Vec::new(),
            peers: BTreeMap::new(),
            pending_heads: 0,
            merging: false,
            publish: PublishStatus::Current,
            last_merged_at_ms: None,
            removals: Vec::new(),
            resets: Resets::default(),
            resets_at_start: Resets::default(),
            hold: None,
            waiting: Vec::new(),
            engine: None,
            merged_copies: BTreeMap::new(),
            void_through: None,
            handed_over_on: BTreeSet::new(),
            password: None,
            forgets: 0,
            claims_dropped: false,
            claim_due: None,
            claimed_at: None,
            decisions: Vec::new(),
        }
    }

    /// The devices whose last accepted copy from `doc` the next round merges
    /// again. In `record`, that round's own, a merge waiting for its save
    /// counts as accepted.
    fn merge_again(&self, doc: DocId, record: &mut VaultRecord) -> BTreeSet<DeviceId> {
        // Whose last accepted copy may have gone when the file was replaced.
        let mut merge_again = BTreeSet::new();
        if record.file_replaced {
            merge_again.extend(record.accepted.keys().copied());
            merge_again.retain(|device| !self.merged_copies.contains_key(device));
        }
        if record.proof == Proof::AwaitingCopy && !self.handed_over_on.contains(&doc) {
            // One merged before the wait began doesn't end it, so it is
            // opened again.
            merge_again.extend(record.accepted.keys().copied());
        }
        // A copy merged and waiting for its save isn't read again meanwhile.
        for waiting in (self.waiting.iter()).filter(|waiting| waiting.doc == doc) {
            if let Some((sequence, _)) = waiting.merge.settled {
                merge_again.remove(&waiting.merge.device);
                let last = record.accepted.entry(waiting.merge.device).or_insert(0);
                *last = (*last).max(sequence);
            }
        }
        merge_again
    }

    /// Adds a problem in place of any other under its key.
    fn raise(&mut self, key: ProblemKey, problem: SyncProblem, readers: Option<&VaultReaders>) {
        self.problems.retain(|(k, _)| *k != key);
        self.problems.push((key, problem));
        cap_problems(&mut self.problems, readers);
    }

    fn clear(&mut self, key: ProblemKey) {
        self.problems.retain(|(k, _)| *k != key);
    }
}

#[derive(Debug, Clone, Copy)]
struct Wanted {
    doc: Option<DocId>,
    enabled: bool,
    /// The vault's id in the account's vault index, as the client names it.
    fleet_vault: Option<FleetVaultId>,
}

/// What a vault joins its document for, which says what its record
/// starts as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JoinedFor {
    /// To sync it, with a ticket the client was given, or to take up a
    /// re-key: the document may give standing.
    Sync,
    /// To take up a vault switched on for this device, or a re-key on the
    /// user's word: nothing has shown the document holds this vault, so
    /// nothing is published until a peer's copy from it merges
    /// ([`Proof::AwaitingCopy`]).
    Unshown,
}

/// How a pairing brought a vault to its document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Arrival {
    Created,
    Joined(JoinedFor),
}

enum Request {
    Create {
        vault: VaultId,
        pairing: u64,
        reply: Reply<DocId>,
    },
    Join {
        vault: VaultId,
        ticket: String,
        joined_for: JoinedFor,
        pairing: u64,
        reply: Reply<DocId>,
    },
    Share {
        vault: VaultId,
        reply: Reply<String>,
    },
    Orphans {
        reply: Reply<Vec<DocId>>,
    },
    CreateFleet {
        reply: Reply<DocId>,
    },
    JoinFleet {
        ticket: String,
        reply: Reply<DocId>,
    },
    ShareFleet {
        reply: Reply<String>,
    },
    WriteFleet {
        record: Box<AccountRecord>,
        reply: Reply<()>,
    },
    WriteSwitch {
        switch: SwitchIntent,
        reply: Reply<()>,
    },
    Release {
        vault: VaultId,
        asked: ReleaseAsked,
        reply: Reply<Removal>,
    },
}

/// Who asked for a vault to be let go from this device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReleaseAsked {
    /// The user, here: the release says this device is switched off.
    Here,
    /// The user, here, as [`Self::Here`], but only while another device
    /// holds this device's present copy, judged against its content hash.
    HereIfHeldElsewhere { present_head: HeadHash },
    /// A switch intent another device wrote, carried out once the stricter
    /// guard allows, judged against the content hash of this device's
    /// present copy.
    SwitchedOff { present_head: HeadHash },
}

impl Request {
    fn fail(self, error: VerbError) {
        match self {
            Self::Create { reply, .. }
            | Self::Join { reply, .. }
            | Self::CreateFleet { reply }
            | Self::JoinFleet { reply, .. } => {
                let _ = reply.send(Err(error));
            }
            Self::WriteFleet { reply, .. } | Self::WriteSwitch { reply, .. } => {
                let _ = reply.send(Err(error));
            }
            Self::Release { reply, .. } => {
                let _ = reply.send(Err(error));
            }
            Self::Share { reply, .. } | Self::ShareFleet { reply } => {
                let _ = reply.send(Err(error));
            }
            Self::Orphans { reply } => {
                let _ = reply.send(Err(error));
            }
        }
    }
}

/// Where the fleet document's session is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FleetPhase {
    Closed,
    Opening,
    Open,
    Missing,
    Waiting { retry_at: Instant },
}

/// The account the client named, and the core's session with its fleet
/// document.
struct AccountSlot {
    config: AccountConfig,
    /// The document the move taken up to get here left. In memory only.
    moved_from: Option<DocId>,
    /// The user's yes to a new recovery code the old one didn't sign, until
    /// its move is followed. In memory only: after a restart it is asked for
    /// again.
    yes: Option<RecoveryChangeId>,
    phase: FleetPhase,
    /// An open or a read is in flight.
    busy: bool,
    /// The document may have changed since the last read.
    dirty: bool,
    /// Results for any other are stale.
    generation: u64,
    attempt: u32,
    /// When an incomplete or failed read is tried again.
    read_retry_at: Option<Instant>,
    /// The reads that may still start, however often the document changes.
    reads_left: Budget,
    /// The newest read, with the fleet key it was made with (which a
    /// later key given for the same document doesn't change).
    read: Option<(Arc<FleetRead>, Arc<FleetKey>)>,
    /// The generation that read was made in.
    read_generation: u64,
    /// Which entries that read couldn't fetch. Held with it, never stored.
    missed: Missed,
    /// Which of that read's listings were past their cap. Held with it,
    /// never stored.
    overflowed: Overflowed,
    /// What that read was made from. Held with it, never stored.
    listing: Arc<Listing>,
    /// The fetches the reads began, but while a read has them.
    fetching: Option<Fetching>,
    /// What the last read kept, while it is more than the state file holds.
    kept_over_cap: Option<Vec<FleetEntry>>,
    problems: BTreeSet<AccountProblem>,
    last_read_ms: Option<u64>,
    /// Where a move to a new fleet document is.
    moving: Moving,
    /// Whether the latest read lists every fleet write this device sealed:
    /// a move isn't followed or run from one that may not, since this
    /// device's word carried over is what that read says.
    own_writes: OwnWrites,
    /// What its other devices answer when asked to sync the document.
    answers: DocAnswers,
    /// The writers a move this device was asked for, or a verb that may
    /// miss nothing, waits for: reads take them first
    /// ([`ReadInput::first`]). In memory only; cleared as a move ends or
    /// another is asked.
    waited_for: BTreeSet<AuthorId>,
    /// The writers the latest read found over their allowance, logged as
    /// they went over.
    over_allowance: BTreeSet<AuthorId>,
    /// Whether a read that missed nothing has found a roster naming this
    /// device: until then reads bound each writer as a known one
    /// ([`ReadInput::knows_roster`]). In memory only.
    knows_roster: bool,
    /// The signatures the account's reads have found good
    /// ([`ReadInput::verified`]). In memory only, dropped with the slot.
    verified: Arc<Mutex<VerifiedOnce>>,
}

/// Whether the account's reads list this device's fleet writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OwnWrites {
    /// The latest read lists every one.
    Read,
    /// One may be missing from the latest read, and from any under way; so
    /// too before any read since the account was named, as a write to the
    /// same document named before may still be landing.
    Unread,
    /// The read under way began once every one had landed, so storing it
    /// makes them read.
    BeingRead,
}

impl AccountSlot {
    /// [`AccountStatus::no_longer_served_by`].
    fn no_longer_served_by(&self, after: Duration) -> Vec<NodeId> {
        let devices = self
            .read
            .iter()
            .flat_map(|(read, _)| &read.view.devices)
            .map(|device| NodeId(device.enrolment.endpoint_id()))
            .collect();
        self.answers.no_longer_served_by(after, &devices)
    }

    fn new(config: AccountConfig, reads: Rate) -> Self {
        Self {
            config,
            moved_from: None,
            yes: None,
            phase: FleetPhase::Closed,
            busy: false,
            dirty: true,
            generation: 0,
            attempt: 0,
            read_retry_at: None,
            reads_left: Budget::new(reads, Instant::now()),
            read: None,
            read_generation: 0,
            missed: Missed::Nothing,
            overflowed: Overflowed::default(),
            listing: Arc::default(),
            fetching: None,
            kept_over_cap: None,
            problems: BTreeSet::new(),
            last_read_ms: None,
            moving: Moving::Idle,
            own_writes: OwnWrites::Unread,
            answers: DocAnswers::default(),
            waited_for: BTreeSet::new(),
            over_allowance: BTreeSet::new(),
            knows_roster: false,
            verified: Arc::default(),
        }
    }

    /// Whether the latest read fetched and listed every entry in full.
    fn missed_nothing(&self) -> bool {
        self.missed == Missed::Nothing && !self.overflowed.any()
    }

    /// Whether the document is to be read again: it may have changed, or an
    /// incomplete or failed read is to be tried again by `now`.
    fn wants_read(&self, now: Instant) -> bool {
        self.dirty || self.read_retry_at.is_some_and(|at| at <= now)
    }

    /// When to try again after a failed open or read, backing off further
    /// with each failure in a row.
    fn back_off(&mut self, tunables: &crate::config::Tunables) -> Instant {
        let delay = backoff(tunables, self.attempt, b"fleet");
        self.attempt = self.attempt.saturating_add(1);
        Instant::now() + delay
    }
}

/// Writes the state file. Every write is of the newest snapshot offered,
/// so an older snapshot can never land after a newer one.
#[derive(Clone, Default)]
struct Persister {
    /// The newest snapshot, by sequence.
    latest: Arc<Mutex<(u64, Vec<u8>)>>,
    /// The sequence on disk. Held while writing, so writes don't overlap.
    written: Arc<Mutex<u64>>,
}

/// How a write went, for the snapshot it wrote or tried to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Flushed {
    sequence: u64,
    ok: bool,
}

impl Persister {
    fn offer(&self, sequence: u64, bytes: Vec<u8>) {
        let mut latest = self.latest.lock().unwrap_or_else(PoisonError::into_inner);
        if sequence > latest.0 {
            *latest = (sequence, bytes);
        }
    }

    /// Writes the newest snapshot, unless it's on disk already.
    fn flush(&self, dir: &Path) -> Flushed {
        let mut written = self.written.lock().unwrap_or_else(PoisonError::into_inner);
        let (sequence, bytes) = self
            .latest
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if sequence <= *written {
            return Flushed {
                sequence: *written,
                ok: true,
            };
        }
        let ok = state_file::store(dir, &bytes).is_ok();
        if ok {
            *written = sequence;
        }
        Flushed { sequence, ok }
    }
}

/// A release sealed to write: the document it was sealed for, the vault's
/// id in the fleet, the other current devices to ask, and this device's
/// switch-off of itself to write before it, if asked here.
struct SealedRelease {
    doc: DocId,
    fleet_vault: FleetVaultId,
    peers: Vec<NodeId>,
    intent: Option<SealedFleetWrite>,
    release: SealedFleetWrite,
}

/// A released holding written to the fleet document, waiting until another
/// current device says it holds it before the vault is removed.
struct PendingRelease {
    /// The vault's document when the release was written: a vault moved to
    /// another since isn't removed on its word.
    doc: DocId,
    /// The vault's id in the fleet: the slot the release holds there, which
    /// no other holding of this device's may take while it waits.
    fleet_vault: keys_account::fleet::VaultId,
    /// The release's content hash: only a device holding this very entry
    /// counts.
    entry: ContentHash,
    asked: ReleaseAsked,
    phase: ReleasePhase,
    /// The devices that said they hold it: one that isn't a current device
    /// by this device's roster now may be once a read brings the roster up
    /// to date, and the read that finishes the release judges them again.
    holders: BTreeSet<NodeId>,
    reply: Reply<Removal>,
    /// The task that writes the release and then asks the other devices;
    /// dropped (so stopped) with the pending release.
    _task: JoinSet<()>,
}

enum ReleasePhase {
    /// The release is being written.
    Writing,
    /// Written: the other devices are being asked whether they hold it,
    /// until `deadline`.
    Asking { deadline: Instant },
    /// One that counts holds it: waiting, until the same `deadline`, for a
    /// whole read of the fleet document that began after the read
    /// `last_read`. The device that answered, or another, may have let the
    /// vault go at the same moment, and the client decides by the read.
    Heard { deadline: Instant, last_read: u64 },
}

impl ReleasePhase {
    /// When the release gives up; `None` while it is being written.
    fn deadline(&self) -> Option<Instant> {
        match self {
            Self::Writing => None,
            Self::Asking { deadline } | Self::Heard { deadline, .. } => Some(*deadline),
        }
    }
}

/// The devices that may hear `me`'s release of the vault at `epoch`, where
/// what `asked` for it takes one that vouches for `me`'s present copy: those
/// that say, by `read`, that they hold it, never empty. `None` where any
/// current device may.
fn vouching_for(
    asked: ReleaseAsked,
    epoch: &FleetVault,
    read: &FleetRead,
    me: &FleetDeviceId,
) -> Result<Option<BTreeSet<FleetDeviceId>>, SwitchOffRefused> {
    let devices = &read.view.devices;
    let copies = match asked {
        ReleaseAsked::Here => return Ok(None),
        ReleaseAsked::HereIfHeldElsewhere { present_head } => {
            epoch.last_copy(devices, me, &present_head)
        }
        ReleaseAsked::SwitchedOff { present_head } => epoch
            .switched_off_copies(devices, me, &present_head)
            .ok_or(SwitchOffRefused::NotSwitchedOff)?,
    };
    let LastCopy::Elsewhere(copies) = copies else {
        return Err(SwitchOffRefused::NotUpToDateElsewhere);
    };
    let vouching: BTreeSet<_> = copies
        .iter()
        .filter(|copy| copy.state == CopyState::UpToDate)
        .map(|copy| copy.device_id)
        .collect();
    if vouching.is_empty() {
        return Err(SwitchOffRefused::NotUpToDateElsewhere);
    }
    Ok(Some(vouching))
}

/// A record of this device's sealed for the fleet document, to be written
/// once its sequence is on disk.
struct SealedFleetWrite {
    doc: DocId,
    sealed: SealedRecord,
    durable: Pin<Box<dyn Future<Output = bool> + Send>>,
    timeout: std::time::Duration,
    /// Ends once the write sealed before this one is done: writes land in
    /// the order they were sealed, since the document keeps only the last
    /// write in each of this device's slots, whatever its sequence.
    after: Option<oneshot::Receiver<()>>,
    /// Dropped once this write is done, which lets the next one go.
    _done: oneshot::Sender<()>,
    /// Held until this write is done or dropped unwritten: while any write
    /// holds one, a read may not list it.
    _in_flight: Arc<()>,
}

impl SealedFleetWrite {
    /// The content hash the written entry will name.
    fn entry(&self) -> ContentHash {
        ContentHash::of(&self.sealed.value)
    }

    /// Writes it, once its sequence is on disk.
    async fn put<T: Transport>(self, transport: Arc<T>) -> Result<(), VerbError> {
        if let Some(earlier) = self.after {
            // Done or abandoned, either way it no longer writes.
            let _ = earlier.await;
        }
        if !self.durable.await {
            return Err(VerbError::StateUnwritable);
        }
        fleet::put(transport, self.doc, self.sealed, self.timeout)
            .await
            .map_err(VerbError::from)
    }
}

enum Next<T> {
    Input(Input<T>),
    Event(Option<TransportEvent>),
    Timer,
    Closed,
}

struct Actor<B: TransportBinder> {
    config: SyncConfig,
    host: SyncHost,
    binder: Arc<B>,
    board: Arc<Board>,
    me: mpsc::WeakUnboundedSender<Input<B::Transport>>,
    gate: Gate,
    node: Node<B::Transport>,
    /// Held by the node that has the transport's stores open.
    stores: Arc<tokio::sync::Mutex<()>>,
    node_generation: u64,
    node_attempt: u32,
    /// How many nodes in a row were lost before they had lasted
    /// `node_steady_after`.
    quick_losses: u32,
    pending_source: Option<(u64, EventSource)>,
    new_source: Option<EventSource>,
    drop_source: bool,
    /// The account's own devices.
    roster: Option<Arc<Roster>>,
    /// The other accounts that write each vault, and their devices. A vault
    /// not here is the account's alone. In memory only.
    others: BTreeMap<VaultId, Arc<OtherAccounts>>,
    account: Option<AccountSlot>,
    /// Bumped whenever the account's status may have changed.
    account_version: u64,
    /// Callers waiting for the bound node.
    node_waiters: Vec<Reply<Arc<B::Transport>>>,
    /// Callers waiting for this device's keys to be read again once the
    /// binding node is bound.
    keys_waiters: Vec<Reply<()>>,
    /// `None` until the client first says what it wants.
    desired: Option<BTreeMap<VaultId, Wanted>>,
    slots: BTreeMap<VaultId, Slot>,
    engines: BTreeMap<VaultId, Attached>,
    state: PersistedState,
    state_sequence: u64,
    state_dirty: bool,
    persister: Persister,
    /// The newest write whose outcome has been taken in.
    persist_reported: u64,
    requests: Vec<Request>,
    /// Answers to KDF decisions, sent after the pass that applied them.
    answers: Vec<round::DecisionAnswer>,
    /// The pairing (create or join) running for each vault, by number: a
    /// result for any other is let go.
    pairings: BTreeMap<VaultId, u64>,
    /// Releases written, or being written, and waiting for another device
    /// to fetch them.
    releases: BTreeMap<VaultId, PendingRelease>,
    /// Ends once the last fleet write sealed is done.
    last_fleet_write: Option<oneshot::Receiver<()>>,
    /// Cloned into every fleet write sealed; held by no write once each is
    /// done or dropped.
    fleet_writes: Arc<()>,
    /// The fleet document the account moved here from, kept open for the
    /// devices still on it, and for the move's window for a device it
    /// removed to read that it was.
    serving: Option<DocId>,
    /// The account's friendships ([`friends`]).
    friends: friends::Friends,
    node_problems: BTreeSet<NodeProblem>,
    network_due: Option<Instant>,
    next_safety_tick: Instant,
    generations: u64,
    /// The documents a round with a peer has finished on since the node
    /// started or the network last changed, each with the last generation
    /// begun before the first did: a read of a later one saw what that peer
    /// had. Kept for every document, as a device joins an account's before
    /// it is named the account's.
    rounds_finished: BTreeMap<DocId, u64>,
    stopped: bool,
}

impl<B: TransportBinder> Actor<B> {
    fn new(
        config: SyncConfig,
        host: SyncHost,
        binder: Arc<B>,
        board: Arc<Board>,
        me: mpsc::WeakUnboundedSender<Input<B::Transport>>,
    ) -> Self {
        let next_safety_tick = Instant::now() + config.tunables.safety_tick;
        Self {
            config,
            host,
            binder,
            board,
            me,
            gate: Gate::default(),
            node: Node::Unbound,
            stores: Arc::default(),
            node_generation: 0,
            node_attempt: 0,
            quick_losses: 0,
            pending_source: None,
            new_source: None,
            drop_source: false,
            roster: None,
            others: BTreeMap::new(),
            account: None,
            account_version: 0,
            node_waiters: Vec::new(),
            keys_waiters: Vec::new(),
            desired: None,
            slots: BTreeMap::new(),
            engines: BTreeMap::new(),
            state: PersistedState::default(),
            state_sequence: 0,
            state_dirty: false,
            persister: Persister::default(),
            persist_reported: 0,
            requests: Vec::new(),
            answers: Vec::new(),
            pairings: BTreeMap::new(),
            releases: BTreeMap::new(),
            last_fleet_write: None,
            fleet_writes: Arc::default(),
            serving: None,
            friends: friends::Friends::default(),
            node_problems: BTreeSet::new(),
            network_due: None,
            next_safety_tick,
            generations: 0,
            rounds_finished: BTreeMap::new(),
            stopped: false,
        }
    }

    async fn run(mut self, mut inputs: mpsc::UnboundedReceiver<Input<B::Transport>>) {
        let Some(waiting) = self.load(&mut inputs).await else {
            return;
        };
        let mut now = Instant::now();
        let first = catch_unwind(AssertUnwindSafe(|| {
            // What came in while the state was being read, in order.
            for input in waiting {
                self.handle(input);
            }
            self.timer(now);
            self.reconcile(now);
            self.publish();
        }));
        if first.is_err() {
            self.recover();
        }
        let mut source: Option<EventSource> = None;
        loop {
            // From the same instant the last pass did its work at, so
            // nothing falls due between the two.
            let wake = self.next_wake(now);
            let next = tokio::select! {
                input = inputs.recv() => input.map_or(Next::Closed, Next::Input),
                event = async {
                    match source.as_mut() {
                        Some(source) => source.recv().await,
                        None => std::future::pending().await,
                    }
                } => Next::Event(event),
                () = tokio::time::sleep_until(wake) => Next::Timer,
            };
            if matches!(next, Next::Event(None)) {
                source = None;
            }
            let overflowed = source.as_ref().is_some_and(EventSource::take_overflow);
            now = Instant::now();
            let step = catch_unwind(AssertUnwindSafe(|| {
                match next {
                    Next::Input(input) => self.handle(input),
                    Next::Event(Some(event)) => self.event(event),
                    // The timer's work runs on every pass, below.
                    Next::Event(None) | Next::Timer => {}
                    Next::Closed => self.stop(None),
                }
                if overflowed {
                    self.mark_all_dirty();
                }
                if !self.stopped {
                    // Whatever woke the loop, what's due is done now, so
                    // the next wake is always in the future.
                    self.timer(now);
                    self.reconcile(now);
                }
                self.publish();
            }));
            if step.is_err() {
                self.recover();
            }
            for answer in self.answers.drain(..) {
                answer.send();
            }
            if let Some(new) = self.new_source.take() {
                source = Some(new);
            }
            if std::mem::take(&mut self.drop_source) {
                source = None;
            }
            if self.stopped {
                shut_down_late_nodes(inputs).await;
                return;
            }
        }
    }

    // ---- start, persistence, plumbing ------------------------------------

    /// Reads the state file. One that can't be read at all is waited for,
    /// never written over: until it reads, verbs that need it are refused
    /// and every other input waits (handed back, in order). `None` if the
    /// service shut down first.
    async fn load(
        &mut self,
        inputs: &mut mpsc::UnboundedReceiver<Input<B::Transport>>,
    ) -> Option<Vec<Input<B::Transport>>> {
        let mut waiting = Vec::new();
        let mut attempt = 0;
        let state = loop {
            match self.read_state().await {
                Loaded::Fresh => break PersistedState::default(),
                Loaded::Read(state) => break state,
                Loaded::Malformed => {
                    self.node_problems.insert(NodeProblem::StateFileUnreadable);
                    self.line(None, ActivityKind::StateFileUnreadable, None, None, None);
                    break PersistedState::default();
                }
                Loaded::Unavailable => {}
            }
            let retry_at = Instant::now() + backoff(&self.config.tunables, attempt, b"state");
            attempt = attempt.saturating_add(1);
            self.board.set_node(NodeStatus {
                phase: NodePhase::Waiting {
                    reason: WaitReason::StateUnavailable,
                    retry_at_ms: Some(self.wall_ms(retry_at)),
                },
                problems: Vec::new(),
            });
            loop {
                tokio::select! {
                    input = inputs.recv() => match input {
                        None => return None,
                        Some(Input::Shutdown { reply }) => {
                            self.board.set_node(NodeStatus {
                                phase: NodePhase::ShutDown,
                                problems: Vec::new(),
                            });
                            let _ = reply.send(());
                            return None;
                        }
                        Some(input) => {
                            // An unlock may be what lets the file be read.
                            let retry = matches!(input, Input::Hint(SyncHint::ScreenUnlocked));
                            if let Some(input) = Self::refused_before_state(input) {
                                waiting.push(input);
                            }
                            if retry {
                                break;
                            }
                        }
                    },
                    () = tokio::time::sleep_until(retry_at) => break,
                }
            }
        };
        self.state = state;
        for tombstone in self.state.tombstones.clone() {
            self.slot(&tombstone.vault).phase = SlotPhase::Removing(tombstone.doc);
        }
        Some(waiting)
    }

    /// Reads the state file, moving one that doesn't parse aside first; one
    /// that can't be moved counts as unreadable, so it isn't written over.
    async fn read_state(&self) -> Loaded {
        let dir = self.config.state_dir.clone();
        let temp = self.config.temp_dir.clone();
        tokio::task::spawn_blocking(move || {
            round::sweep_temp(&temp, None);
            match state_file::load(&dir) {
                Loaded::Malformed if state_file::set_aside(&dir).is_err() => Loaded::Unavailable,
                loaded => loaded,
            }
        })
        .await
        .unwrap_or(Loaded::Unavailable)
    }

    /// Before the state is read: a pairing, share, removal or orphan list
    /// is refused (the user can try again), and anything else, the client's
    /// list included, is handed back to wait.
    fn refused_before_state(input: Input<B::Transport>) -> Option<Input<B::Transport>> {
        let unavailable = VerbError::NodeUnavailable(WaitReason::StateUnavailable);
        match input {
            Input::Create { reply, .. }
            | Input::Join { reply, .. }
            | Input::TakeUp { reply, .. }
            | Input::CreateFleet { reply }
            | Input::JoinFleet { reply, .. } => {
                let _ = reply.send(Err(unavailable));
            }
            Input::Share { reply, .. } | Input::ShareFleet { reply } => {
                let _ = reply.send(Err(unavailable));
            }
            Input::Remove { reply, .. } | Input::Release { reply, .. } => {
                let _ = reply.send(Err(unavailable));
            }
            Input::Orphans { reply } => {
                let _ = reply.send(Err(unavailable));
            }
            Input::FirstCopy { reply, .. } => {
                let _ = reply.send(Err(unavailable));
            }
            Input::WriteFleet { reply, .. }
            | Input::Establish { reply, .. }
            | Input::ForgetAccount { reply } => {
                let _ = reply.send(Err(unavailable));
            }
            Input::StartFriendship { reply, .. } | Input::JoinFriendship { reply, .. } => {
                let _ = reply.send(Err(unavailable));
            }
            Input::TendFriendships { reply, .. } => {
                let _ = reply.send(Err(unavailable));
            }
            Input::EndFriendship { reply, .. } => {
                let _ = reply.send(Err(unavailable));
            }
            Input::Move { reply, .. } => {
                let _ = reply.send(Err(unavailable.into()));
            }
            Input::FollowNewRecoveryCode { reply, .. } => {
                let _ = reply.send(Err(unavailable.into()));
            }
            Input::IndexVault { reply, .. } => {
                let _ = reply.send(Err(unavailable.into()));
            }
            Input::TakePart { reply, .. } => {
                let _ = reply.send(Err(unavailable));
            }
            Input::Password { asked, .. } => asked.refuse(unavailable.into()),
            Input::SealedFactors { reply, .. } | Input::SealedFactorsFrom { reply, .. } => {
                let _ = reply.send(Err(unavailable));
            }
            Input::RekeyOffer { reply, .. } => {
                let _ = reply.send(Err(unavailable));
            }
            Input::SwitchedOn { reply } => {
                let _ = reply.send(Err(unavailable));
            }
            Input::SwitchedOff { reply } => {
                let _ = reply.send(Err(unavailable));
            }
            Input::SwitchOn { reply, .. } => {
                let _ = reply.send(Err(unavailable.into()));
            }
            Input::RekeyVault { reply, .. } => {
                let _ = reply.send(Err(unavailable.into()));
            }
            input => return Some(input),
        }
        None
    }

    fn send(me: &mpsc::WeakUnboundedSender<Input<B::Transport>>, input: Input<B::Transport>) {
        let _ = Self::deliver(me, input);
    }

    /// Queues `input`, or hands it back if the actor has gone.
    fn deliver(
        me: &mpsc::WeakUnboundedSender<Input<B::Transport>>,
        input: Input<B::Transport>,
    ) -> Result<(), Input<B::Transport>> {
        match me.upgrade() {
            Some(me) => me.send(input).map_err(|e| e.0),
            None => Err(input),
        }
    }

    fn now_ms(&self) -> u64 {
        self.config.clock.now_ms()
    }

    fn next_generation(&mut self) -> u64 {
        self.generations += 1;
        self.generations
    }

    fn slot(&mut self, vault: &VaultId) -> &mut Slot {
        self.slots.entry(vault.clone()).or_insert_with(Slot::new)
    }

    fn state_changed(&mut self) {
        self.state_dirty = true;
    }

    fn line(
        &self,
        vault: Option<&VaultId>,
        kind: ActivityKind,
        peer: Option<String>,
        hash: Option<String>,
        count: Option<u64>,
    ) {
        self.board.activity(SyncActivity {
            at_ms: self.now_ms(),
            vault_token: vault.map(redact::vault_token),
            kind,
            peer_prefix: peer,
            hash_prefix: hash,
            count,
        });
    }

    fn lines(&self, vault: &VaultId, lines: Vec<Line>) {
        for line in lines {
            self.line(Some(vault), line.kind, line.peer, line.hash, line.count);
        }
    }

    /// The document `vault` should be running, if any.
    fn wanted_doc(&self, vault: &VaultId) -> Option<DocId> {
        if self.state.tombstones.iter().any(|t| &t.vault == vault) {
            return None;
        }
        let wanted = self.desired.as_ref()?.get(vault)?;
        wanted.enabled.then_some(wanted.doc).flatten()
    }

    /// The vault that holds `doc`, by the client's list or the core's
    /// records.
    fn holder_of(&self, doc: DocId) -> Option<VaultId> {
        let desired = self
            .desired
            .iter()
            .flatten()
            .find(|(_, w)| w.doc == Some(doc))
            .map(|(v, _)| v.clone());
        desired
            .or_else(|| {
                self.state
                    .vaults
                    .iter()
                    .find(|(_, r)| r.doc == Some(doc))
                    .map(|(v, _)| v.clone())
            })
            .or_else(|| {
                self.state
                    .tombstones
                    .iter()
                    .find(|t| t.doc == doc)
                    .map(|t| t.vault.clone())
            })
    }

    fn mark_all_dirty(&mut self) {
        for slot in self.slots.values_mut() {
            slot.dirty = true;
        }
    }

    fn bound(&self) -> Option<Binding<B::Transport>> {
        match &self.node {
            Node::Bound { running, device } => {
                Some((Arc::clone(&running.transport), device.clone()))
            }
            _ => None,
        }
    }

    /// The node, once this device is enrolled: what vault documents need.
    fn enrolled(&self) -> Option<(Arc<B::Transport>, Arc<DeviceSyncKeys>)> {
        match self.bound() {
            Some((transport, Some(device))) => Some((transport, device)),
            _ => None,
        }
    }

    /// Why [`Self::enrolled`] gives nothing. A device's keys are read as its
    /// node is bound, so until then whether it's enrolled can't be told.
    fn not_enrolled(&self) -> VerbError {
        match self.node_unavailable() {
            Some(reason) => VerbError::NodeUnavailable(reason),
            None if self.bound().is_none() => VerbError::FleetUnread,
            None => VerbError::NotEnrolled,
        }
    }

    fn account_doc(&self) -> Option<DocId> {
        self.account.as_ref().map(|a| a.config.doc)
    }

    /// The fleet document the core holds for an account: the named one's,
    /// or, until one is named, the one the state file keeps. Never a
    /// vault's.
    fn fleet_doc(&self) -> Option<DocId> {
        self.account_doc()
            .or_else(|| self.state.fleet.as_ref().map(|f| f.doc))
    }

    fn account_changed(&mut self) {
        self.account_version += 1;
    }

    fn node_unavailable(&self) -> Option<WaitReason> {
        match &self.node {
            Node::Waiting { reason, .. } => Some(*reason),
            Node::Suspended | Node::ShutDown => Some(WaitReason::Suspended),
            _ => None,
        }
    }

    // ---- inputs ----------------------------------------------------------

    #[allow(clippy::too_many_lines)]
    fn handle(&mut self, input: Input<B::Transport>) {
        match input {
            Input::SetDesired { wanted, reply } => {
                let _ = reply.send(self.set_desired(wanted));
            }
            #[cfg(feature = "testing")]
            Input::SetOtherAccounts { vault, accounts } => {
                self.others.insert(vault.clone(), accounts);
                self.slot(&vault).dirty = true;
            }
            // With an account named, the roster is the fleet document's
            // alone.
            Input::SetRoster(roster) => {
                if self.account.is_none() {
                    self.roster = Some(roster);
                    self.mark_all_dirty();
                }
            }
            Input::SetAccount { account, reply } => match self.set_account(account.as_deref()) {
                // Named once the device's enrolment is stored: its keys may
                // be new, so the reply waits until they are read again. The
                // account's status is published first, so a caller that
                // reads it after the reply sees the account it named.
                // An account named is answered once the state file holds the
                // naming: a client stores a move it took up only on Ok, and
                // naming it again after an error waits the same way.
                Ok(()) => {
                    self.board
                        .set_account(self.account_version, || self.account_status());
                    if account.is_some() {
                        self.reply_once_durable(reply);
                    } else {
                        self.refresh_device_keys(vec![reply]);
                    }
                }
                Err(e) => {
                    let _ = reply.send(Err(e));
                }
            },
            Input::CreateFleet { reply } => self.request(Request::CreateFleet { reply }),
            Input::JoinFleet { ticket, reply } => {
                self.request(Request::JoinFleet { ticket, reply });
            }
            Input::ShareFleet { reply } => self.request(Request::ShareFleet { reply }),
            Input::WriteFleet { record, reply } => {
                self.request(Request::WriteFleet { record, reply });
            }
            Input::StartFriendship {
                person,
                account,
                reply,
            } => self.start_friendship(person, account, reply),
            Input::JoinFriendship {
                person,
                account,
                place,
                reply,
            } => self.join_friendship(person, account, *place, reply),
            Input::FriendshipArrived(arrived) => self.friendship_arrived(*arrived),
            Input::FriendshipOpened {
                person,
                generation,
                result,
            } => self.friendship_opened(&person, generation, result),
            Input::FriendshipRead {
                person,
                generation,
                result,
            } => self.friendship_read(&person, generation, result),
            Input::TendFriendships {
                account,
                name,
                reply,
            } => self.tend_friendships(account, name.as_deref(), reply),
            Input::EndFriendship {
                person,
                account,
                reply,
            } => self.end_friendship(person, &account, reply),
            Input::Move { request, reply } => self.run_move(*request, reply),
            Input::FollowNewRecoveryCode { yes, reply } => {
                let answer = self.follow_new_recovery_code(yes);
                // On the board before the answer, as the naming above is.
                self.board
                    .set_account(self.account_version, || self.account_status());
                let _ = reply.send(answer);
            }
            Input::IndexVault { request, reply } => self.index_vault(*request, reply),
            Input::IndexTicket {
                request,
                doc,
                fleet_vault,
                ticket,
                factors,
                reply,
            } => self.index_ticket(&request, doc, fleet_vault, &ticket, &factors, reply),
            Input::TakePart { request, reply } => self.take_part(*request, reply),
            Input::TakePartTickets {
                request,
                held,
                left_out,
                reply,
            } => self.take_part_tickets(&request, &held, *left_out, reply),
            Input::Password { of, asked } => self.password(of, asked),
            Input::PasswordHeld { of, asked, held } => self.password_held(&of, asked, &held),
            Input::ClaimsDropped(vaults) => self.claims_dropped(vaults),
            Input::RekeyOffer {
                vault,
                vault_key,
                reply,
            } => {
                let _ = reply.send(self.rekey_offer(&vault, &vault_key));
            }
            Input::SealedFactors { request, reply } => self.sealed_factors(*request, reply),
            Input::SealedFactorsFrom {
                request,
                held,
                reply,
            } => self.sealed_factors_from(&request, &held, reply),
            Input::TakeUp { request, reply } => self.take_up(*request, reply),
            Input::TakeUpFrom {
                request,
                held,
                reply,
            } => self.take_up_from(&request, &held, reply),
            Input::RekeyVault { request, reply } => self.rekey_vault(*request, reply),
            Input::RekeyVaultDoc {
                request,
                made,
                reply,
            } => self.rekey_vault_into(&request, *made, reply),
            Input::SwitchOn { request, reply } => self.switch_on(*request, reply),
            Input::SwitchOnTicket {
                request,
                doc,
                ticket,
                factors,
                reply,
            } => self.switch_on_ticket(&request, doc, &ticket, &factors, reply),
            Input::SwitchedOn { reply } => self.switched_on(reply),
            Input::SwitchedOff { reply } => self.switched_off(reply),
            Input::WriteSwitch { switch, reply } => {
                self.request(Request::WriteSwitch { switch, reply });
            }
            Input::RemovalNewDoc {
                token,
                node_generation,
                result,
                reply,
            } => self.removal_new_doc(token, node_generation, result, reply),
            Input::RemovalOldDoc {
                token,
                node_generation,
                written,
                result,
                reply,
            } => self.removal_old_doc(token, node_generation, *written, result, reply),
            Input::Followed {
                token,
                node_generation,
                result,
            } => self.followed(token, node_generation, result),
            Input::ForgetAccount { reply } => self.forget_account(reply),
            Input::Forgotten { result, reply } => self.forgotten(result, reply),
            Input::Node { reply } => match (&self.node, self.node_unavailable()) {
                (Node::Bound { running, .. }, _) => {
                    let _ = reply.send(Ok(Arc::clone(&running.transport)));
                }
                (Node::Waiting { retry_at, .. }, Some(reason)) if *retry_at > Instant::now() => {
                    let _ = reply.send(Err(VerbError::NodeUnavailable(reason)));
                }
                (Node::Suspended | Node::ShutDown, Some(reason)) => {
                    let _ = reply.send(Err(VerbError::NodeUnavailable(reason)));
                }
                _ => self.node_waiters.push(reply),
            },
            Input::FleetOpened { generation, result } => self.fleet_opened(generation, result),
            Input::FleetEntryArrived => self.fleet_entry_arrived(),
            Input::FleetRead {
                generation,
                key,
                result,
            } => self.fleet_read(generation, key, result),
            Input::DeviceKeys {
                node_generation,
                device,
                done,
            } => {
                // A failed read changes nothing: the keys held stay held,
                // and are read again at the next bind or screen unlock.
                if node_generation == self.node_generation
                    && let Ok(device) = device
                    && let Node::Bound { device: slot, .. } = &mut self.node
                    && signing_key(slot.as_deref()) != signing_key(device.as_deref())
                {
                    *slot = device;
                    self.mark_all_dirty();
                    // What the account asks this device is read by its keys.
                    self.account_version += 1;
                }
                answer_all(done);
            }
            Input::Create { vault, reply } => {
                if self.account.is_some()
                    && let Err(refused) = room_in(self.latest_read(), FleetView::room_for_vault)
                {
                    let _ = reply.send(Err(refused));
                    return;
                }
                let Some(pairing) = self.begin_pairing(&vault) else {
                    let _ = reply.send(Err(VerbError::PairingInFlight));
                    return;
                };
                self.request(Request::Create {
                    vault,
                    pairing,
                    reply,
                });
            }
            Input::Join {
                vault,
                ticket,
                reply,
            } => {
                let Some(pairing) = self.begin_pairing(&vault) else {
                    let _ = reply.send(Err(VerbError::PairingInFlight));
                    return;
                };
                self.request(Request::Join {
                    vault,
                    ticket,
                    joined_for: JoinedFor::Sync,
                    pairing,
                    reply,
                });
            }
            Input::Share { vault, reply } => self.request(Request::Share { vault, reply }),
            Input::Orphans { reply } => self.request(Request::Orphans { reply }),
            Input::DocOf { vault, reply } => {
                let _ = reply.send(Ok(self.doc_of(&vault)));
            }
            Input::FirstCopy {
                vault,
                opener,
                reply,
            } => self.first_copy(vault, opener, reply),
            Input::Remove { vault, reply } => self.remove(&vault, reply),
            Input::Attach { vault, engine } => self.attach(&vault, engine),
            Input::Detach { vault } => {
                self.engines.remove(&vault);
                let slot = self.slot(&vault);
                slot.merging = false;
                slot.dirty = true;
            }
            Input::Hint(hint) => self.hint(hint),
            Input::Release {
                vault,
                asked,
                reply,
            } => self.request(Request::Release {
                vault,
                asked,
                reply,
            }),
            Input::ReleaseWritten {
                vault,
                entry,
                result,
            } => self.release_written(&vault, entry, result),
            Input::ReleaseHeld { vault, entry, peer } => self.release_held(&vault, entry, peer),
            Input::Establish { vault, doc, reply } => {
                if let Err(e) = self.establish(&vault, doc) {
                    let _ = reply.send(Err(e));
                    return;
                }
                // Answered once the proof is on disk: a client that's told
                // it took can rely on it after a relaunch.
                let durable = self.made_durable();
                tokio::spawn(async move {
                    let result = if durable.await {
                        Ok(())
                    } else {
                        Err(VerbError::StateUnwritable)
                    };
                    let _ = reply.send(result);
                });
            }
            Input::AdoptKdf {
                vault,
                owner,
                hash,
                save,
                reply,
            } => {
                let verdict = if self.engines.contains_key(&vault) {
                    KdfVerdict::Adopt { save, reply }
                } else {
                    let _ = reply.send(Err(VerbError::VaultLocked));
                    return;
                };
                self.decide(&vault, owner, hash, verdict);
            }
            Input::DeclineKdf {
                vault,
                owner,
                hash,
                reply,
            } => self.decide(&vault, owner, hash, KdfVerdict::Decline { reply }),
            Input::AskAboutKdfAgain {
                vault,
                owner,
                reply,
            } => {
                let _ = reply.send(self.ask_about_kdf_again(&vault, owner));
            }
            Input::Vouched {
                vault,
                attachment,
                vouched,
                held,
            } => {
                if held == MirrorHeld::Short {
                    // Not the vault's own, so not one to publish either.
                    self.file_short(&vault);
                    return;
                }
                self.mirror_held(&vault, attachment, vouched.hash, held);
                if self.state.tombstones.iter().any(|t| t.vault == vault) {
                    return;
                }
                // A vault with no room for a record has nothing to publish.
                let Some(record) = self.record_mut(&vault) else {
                    return;
                };
                if record.vouched != Some(vouched) {
                    record.vouched = Some(vouched);
                    self.state_changed();
                }
                let slot = self.slot(&vault);
                slot.memo.publish_mismatch = None;
                slot.resets.file_changes += 1;
                if slot
                    .hold
                    .as_ref()
                    .is_some_and(|hold| hold.before != vouched.hash)
                {
                    slot.hold = None;
                }
                slot.dirty = true;
            }
            Input::Merging { vault, generation } => {
                if let Some(slot) = self.slots.get_mut(&vault)
                    && slot.generation == generation
                {
                    slot.merging = true;
                }
            }
            Input::Bound { generation, result } => self.bound_done(generation, result),
            Input::Paired {
                vault,
                result,
                arrival,
                pairing,
                node_generation,
                reply,
            } => self.paired(&vault, result, arrival, pairing, node_generation, reply),
            Input::Retap { vault, attachment } => {
                if self
                    .engines
                    .get(&vault)
                    .is_some_and(|a| a.attachment == attachment)
                {
                    self.subscribe(&vault);
                }
            }
            Input::Done {
                vault,
                generation,
                op,
            } => self.done(&vault, generation, op),
            Input::Persisted(flushed) => {
                // Writes report out of order; only the newest one counts.
                if flushed.sequence < self.persist_reported {
                    return;
                }
                self.persist_reported = flushed.sequence;
                if flushed.ok {
                    self.node_problems.remove(&NodeProblem::StateFileUnwritable);
                } else {
                    // Tried again with the next change, or the next tick.
                    self.node_problems.insert(NodeProblem::StateFileUnwritable);
                }
            }
            Input::Shutdown { reply } => self.stop(Some(reply)),
            #[cfg(feature = "testing")]
            Input::Panic => panic!("injected for testing"),
        }
    }

    /// Names the account (or, with `None`, says the device has none),
    /// taking up the move waiting for the client if it names that. A new
    /// account's document starts with no record, and its roster with none:
    /// nothing is read from any vault document until its first read.
    fn set_account(&mut self, account: Option<&AccountConfig>) -> Result<(), VerbError> {
        if let Some(config) = account {
            let a_vaults = self
                .state
                .vaults
                .values()
                .any(|r| r.doc == Some(config.doc))
                || self.state.tombstones.iter().any(|t| t.doc == config.doc)
                || self
                    .desired
                    .iter()
                    .flatten()
                    .any(|(_, w)| w.doc == Some(config.doc));
            if a_vaults || self.is_a_friendships(config.doc) {
                return Err(VerbError::DocInUse);
            }
        }
        // The move waiting for the client, named: it is taken up. One to a
        // new recovery code named under the old would leave this device
        // trusting a code the account has left.
        let taken_up = match (&self.account, account) {
            (Some(slot), Some(config)) => match &slot.moving {
                Moving::Ready(moved) if moved.moved.named_by(config, &slot.config) => {
                    Some(((**moved).clone(), slot.config.doc))
                }
                Moving::Ready(moved)
                    if moved.moved.new_recovery().is_some() && config.doc == moved.moved.doc =>
                {
                    return Err(VerbError::MoveInFlight);
                }
                _ => None,
            },
            _ => None,
        };
        let same = match (&mut self.account, account) {
            (Some(slot), Some(config)) if slot.config == *config => {
                // The same account and document: the fleet key given now
                // is the one to read with (it may correct a wrong one).
                slot.config.fleet_key = Arc::clone(&config.fleet_key);
                slot.dirty = true;
                // A document found missing is opened again: the client
                // names the account again once it has joined it.
                if slot.phase == FleetPhase::Missing {
                    slot.phase = FleetPhase::Closed;
                    self.account_version += 1;
                }
                true
            }
            (None, None) => true,
            _ => false,
        };
        if !same {
            // Keys read for another account, or none, are read again.
            if let Node::Bound { device, .. } = &mut self.node {
                *device = None;
            }
            // Another document named: the old one isn't this device's
            // account any more, so stop syncing it. The same document, or
            // none named, stays open, and so does one a move taken up
            // leaves, for the devices still on it.
            if let Some(old) = self.fleet_doc()
                && taken_up.is_none()
                && account.is_some_and(|config| config.doc != old)
                && let Some((transport, _)) = self.bound()
            {
                let timeout = self.config.tunables.transport_call_timeout;
                tokio::spawn(async move {
                    let _ = tokio::time::timeout(timeout, transport.leave_doc(old)).await;
                });
            }
            // The document served for devices still on it is the account's
            // being left, unless the move taken up serves it on, or it is
            // the very document named now.
            if taken_up.is_none()
                && let Some(served) = self.serving.take()
                && account.is_none_or(|config| config.doc != served)
                && let Some((transport, _)) = self.bound()
            {
                let timeout = self.config.tunables.transport_call_timeout;
                tokio::spawn(async move {
                    let _ = tokio::time::timeout(timeout, transport.leave_doc(served)).await;
                });
            }
            // Naming another account in place of this one takes none of its
            // friendships along.
            let another = account.is_some_and(|config| self.is_another_account(config));
            // A move the slot kept, unless it is the one taken up now.
            let move_docs = self
                .account
                .as_ref()
                .map(|a| a.moving.docs())
                .unwrap_or_default();
            self.account = None;
            self.roster = None;
            self.others.clear();
            // What is remembered of the friendships goes with the fleet
            // record: a move taken up, or no account named, keeps it.
            self.forget_friend_sessions();
            let friendship_docs: Vec<DocId> = self.friendship_docs().collect();
            // A release was written to the account it leaves, and is heard
            // only by that account's devices.
            for (_, pending) in std::mem::take(&mut self.releases) {
                let _ = pending.reply.send(Err(VerbError::Superseded));
            }
            self.mark_all_dirty();
            // With no account named, what was kept stays, held for the
            // document it was kept for, so a client that briefly names none
            // loses nothing; naming another document replaces it.
            if let Some(config) = account {
                if let Some((moved, from)) = &taken_up {
                    self.take_up_move(moved, *from);
                } else if self.state.fleet.as_ref().map(|f| f.doc) != Some(config.doc) {
                    self.start_fleet_record(config.doc, another);
                }
                let mut slot =
                    AccountSlot::new(config.clone(), self.config.tunables.fleet_read_rate());
                slot.moved_from = taken_up.map(|(_, from)| from);
                slot.generation = self.next_generation();
                self.account = Some(slot);
            }
            for doc in move_docs.into_iter().chain(friendship_docs) {
                self.let_go_of(doc, LetGo::Leave);
            }
            self.account_changed();
        }
        Ok(())
    }

    /// Whether `config` names another account than the one named: under
    /// another recovery key, and not at the document this one moved from, by
    /// a client that couldn't store a move to a new recovery code.
    fn is_another_account(&self, config: &AccountConfig) -> bool {
        self.account.as_ref().is_some_and(|slot| {
            config.recovery != slot.config.recovery && slot.moved_from != Some(config.doc)
        })
    }

    /// Starts the record of `doc`, the fleet document named in place of the
    /// one on record, with the friendships on record unless it is `another`
    /// account's. They are the account's wherever its fleet document is, and
    /// a client that stopped before storing a move it took up names the
    /// document it left: without its records, a device would follow any link
    /// there. Forgetting the account drops them.
    fn start_fleet_record(&mut self, doc: DocId, another: bool) {
        let left = self.state.fleet.take().filter(|_| !another);
        self.state.fleet = Some(FleetRecord {
            friendships: left.map(|left| left.friendships).unwrap_or_default(),
            ..FleetRecord::new(doc)
        });
        self.state_changed();
    }

    /// Reads this device's keys again, then answers each of `done`. A node
    /// binding now reads them again once it is bound; one not bound at all
    /// reads them as it binds.
    fn refresh_device_keys(&mut self, done: Vec<Reply<()>>) {
        match self.node {
            Node::Bound { .. } => {}
            Node::Binding { .. } => {
                self.keys_waiters.extend(done);
                return;
            }
            _ => {
                answer_all(done);
                return;
            }
        }
        let store = Arc::clone(&self.host.identity);
        let gate = self.gate.clone();
        let timeout = self.config.tunables.foreign_call_timeout;
        let node_generation = self.node_generation;
        let me = self.me.clone();
        tokio::spawn(async move {
            let device = read_device_keys(store, &gate, timeout).await;
            Self::send(
                &me,
                Input::DeviceKeys {
                    node_generation,
                    device,
                    done,
                },
            );
        });
    }

    fn set_desired(&mut self, wanted: Vec<VaultSyncWanted>) -> Result<(), VerbError> {
        if wanted.len() > MAX_VAULTS {
            return Err(VerbError::TooManyVaults);
        }
        // One document, one vault (S12): within the list, and against
        // what the core holds. A document moves to another vault only once
        // the vault holding it is removed.
        let mut named: BTreeMap<DocId, &VaultId> = BTreeMap::new();
        for w in &wanted {
            if let Some(doc) = w.doc
                && (*named.entry(doc).or_insert(&w.vault) != &w.vault
                    || self.held_by_other(doc, &w.vault))
            {
                return Err(VerbError::DocInUse);
            }
        }
        // In force before any record is made, so a record that makes way at
        // the cap is one the new list doesn't want.
        let wanted: Vec<VaultSyncWanted> = wanted
            .into_iter()
            // A removal outranks a stale registry entry.
            .filter(|w| !self.state.tombstones.iter().any(|t| t.vault == w.vault))
            .collect();
        let fleet_vault_before: BTreeMap<VaultId, Option<FleetVaultId>> = self
            .desired
            .iter()
            .flatten()
            .map(|(vault, w)| (vault.clone(), w.fleet_vault))
            .collect();
        self.desired = Some(
            wanted
                .iter()
                .map(|w| {
                    (
                        w.vault.clone(),
                        Wanted {
                            doc: w.doc,
                            enabled: w.enabled,
                            fleet_vault: w.fleet_vault,
                        },
                    )
                })
                .collect(),
        );
        for w in wanted {
            // A vault's record changes document only for another document:
            // a list that names none (one the client sent before it
            // recorded what create or join returned) leaves the record and
            // its proof alone. Only a removal forgets a document.
            if let Some(doc) = w.doc
                && self.state.vaults.get(&w.vault).map(|r| r.doc) != Some(Some(doc))
                && let Some(record) = self.record_mut(&w.vault)
            {
                record.set_doc(Some(doc));
                self.state_dirty = true;
                self.slot(&w.vault).forget_document();
            }
            // Standing follows the vault's id in the account.
            let renamed = fleet_vault_before.get(&w.vault).copied().flatten() != w.fleet_vault;
            self.slot(&w.vault).dirty |= renamed;
        }
        Ok(())
    }

    /// Whether a record or an unfinished removal of a vault other than
    /// `vault` holds `doc`.
    fn held_by_other(&self, doc: DocId, vault: &VaultId) -> bool {
        self.is_the_accounts(doc)
            || self
                .state
                .vaults
                .iter()
                .any(|(v, r)| v != vault && r.doc == Some(doc))
            || self
                .state
                .tombstones
                .iter()
                .any(|t| t.doc == doc && &t.vault != vault)
    }

    /// The vault's record, made if there is room: at the cap, a record that
    /// neither a wanted vault nor a removal needs makes way. Until the
    /// client has said what it wants, none is known to be spare.
    fn record_mut(&mut self, vault: &VaultId) -> Option<&mut VaultRecord> {
        if !self.state.vaults.contains_key(vault) && self.state.vaults.len() >= MAX_VAULTS {
            let desired = self.desired.as_ref()?;
            let spare = self
                .state
                .vaults
                .keys()
                .find(|v| {
                    !desired.contains_key(*v)
                        && !self.state.tombstones.iter().any(|t| &t.vault == *v)
                })
                .cloned()?;
            self.state.vaults.remove(&spare);
            self.state_dirty = true;
        }
        Some(self.state.vaults.entry(vault.clone()).or_default())
    }

    /// Starts a pairing for `vault`; `None` while one is still running.
    /// Two at once could each let go of the document the other runs.
    fn begin_pairing(&mut self, vault: &VaultId) -> Option<u64> {
        if self.pairings.contains_key(vault) {
            return None;
        }
        let pairing = self.next_generation();
        self.pairings.insert(vault.clone(), pairing);
        Some(pairing)
    }

    /// Ends the pairing, if it is still the vault's.
    fn end_pairing(&mut self, vault: &VaultId, pairing: u64) {
        if self.pairings.get(vault) == Some(&pairing) {
            self.pairings.remove(vault);
        }
    }

    /// Fails every queued request, ending the pairings among them.
    fn fail_requests(&mut self, error: VerbError) {
        for request in std::mem::take(&mut self.requests) {
            self.fail_request(request, error);
        }
    }

    fn fail_request(&mut self, request: Request, error: VerbError) {
        if let Request::Create { vault, pairing, .. } | Request::Join { vault, pairing, .. } =
            &request
        {
            self.end_pairing(vault, *pairing);
        }
        request.fail(error);
    }

    fn request(&mut self, request: Request) {
        if let Some(reason) = self.node_unavailable()
            && !matches!(self.node, Node::Waiting { retry_at, .. } if retry_at <= Instant::now())
        {
            self.fail_request(request, VerbError::NodeUnavailable(reason));
            return;
        }
        self.requests.push(request);
    }

    fn attach(&mut self, vault: &VaultId, engine: Arc<dyn VaultEngine>) {
        let attachment = self.next_generation();
        self.engines.insert(
            vault.clone(),
            Attached {
                engine,
                attachment,
                latest_vouch: Arc::default(),
            },
        );
        self.subscribe(vault);
        let slot = self.slot(vault);
        // This engine's mirror may lack what an earlier one never saved, so
        // those copies are merged again: into one that has them, they change
        // nothing.
        slot.waiting.clear();
        slot.engine = Some(AttachedMirror {
            attachment,
            saved: None,
            reported: false,
        });
        slot.memo.unlocked();
        slot.resets.unlocks += 1;
        // Something else may have changed the file's password meanwhile.
        slot.password = None;
        slot.dirty = true;
    }

    /// Hands the attached engine its tap. One that finds an earlier
    /// engine's subscription still running asks again a while later, for
    /// as long as it is the one attached.
    fn subscribe(&mut self, vault: &VaultId) {
        let Some(attached) = self.engines.get(vault) else {
            return;
        };
        let me = self.me.clone();
        let tapped = vault.clone();
        let latest = Arc::clone(&attached.latest_vouch);
        let attachment = attached.attachment;
        let tap = PersistenceTap::new(Arc::new(move |vouched: Vouched, held| {
            // Set before the report is queued, so a merge starting after
            // this point knows the file isn't its own save.
            if held != MirrorHeld::Short {
                *latest.lock().unwrap_or_else(PoisonError::into_inner) = Some(vouched.hash);
            }
            Self::send(
                &me,
                Input::Vouched {
                    vault: tapped.clone(),
                    attachment,
                    vouched,
                    held,
                },
            );
        }));
        let subscriber = Arc::clone(&attached.engine);
        let gate = self.gate.clone();
        let timeout = self.config.tunables.foreign_call_timeout;
        let subscribing = vault.clone();
        let retry = self.me.clone();
        tokio::spawn(async move {
            // An engine that never returns from this costs its vault one
            // thread, and its reports: that vault publishes nothing new
            // until another engine is attached.
            let called = gate
                .call(Some(&subscribing), Trait::Tap, timeout, move || {
                    subscriber.subscribe_persistence(tap);
                })
                .await;
            if matches!(called, Called::Busy) {
                tokio::time::sleep(timeout).await;
                Self::send(
                    &retry,
                    Input::Retap {
                        vault: subscribing,
                        attachment,
                    },
                );
            }
        });
    }

    fn hint(&mut self, hint: SyncHint) {
        let now = Instant::now();
        match hint {
            SyncHint::ScreenUnlocked => {
                if let Node::Waiting { reason, .. } = self.node
                    && matches!(
                        reason,
                        WaitReason::IdentityLocked | WaitReason::IdentityFailed
                    )
                {
                    self.node = Node::Waiting {
                        reason,
                        retry_at: now,
                    };
                    self.node_attempt = 0;
                }
                self.refresh_device_keys(Vec::new());
                self.mark_all_dirty();
            }
            SyncHint::NetworkChanged => {
                // The device may have slept: what its peers had before says
                // nothing of now. The change dials them all again.
                self.rounds_finished.clear();
                self.network_due = Some(now + self.config.tunables.network_debounce);
            }
            SyncHint::AppForeground => {
                if matches!(self.node, Node::Suspended) {
                    self.node = Node::Unbound;
                }
                self.mark_all_dirty();
            }
            SyncHint::AppBackground => self.suspend(),
            SyncHint::FileMayHaveChanged(vault) => {
                let slot = self.slot(&vault);
                slot.memo.publish_mismatch = None;
                slot.resets.file_changes += 1;
                slot.dirty = true;
            }
        }
    }

    /// Queues the user's decision on a pending KDF change for the vault's
    /// next round, which carries it out before anything else.
    fn decide(&mut self, vault: &VaultId, owner: DeviceId, hash: ContentHash, verdict: KdfVerdict) {
        match self.slots.get_mut(vault) {
            Some(slot) if matches!(slot.phase, SlotPhase::Running(_)) => {
                slot.decisions.push(KdfDecision {
                    owner,
                    hash,
                    verdict,
                });
                slot.dirty = true;
            }
            _ => verdict.fail(VerbError::NotRunning),
        }
    }

    /// Forgets what the user declined from each other account that lists
    /// `owner`, and has the vault's round run to read what was refused for
    /// it.
    fn ask_about_kdf_again(&mut self, vault: &VaultId, owner: DeviceId) -> Result<(), VerbError> {
        let running =
            (self.slots.get(vault)).is_some_and(|slot| matches!(slot.phase, SlotPhase::Running(_)));
        if !running {
            return Err(VerbError::NotRunning);
        }
        let readers = self.readers(vault).ok_or(match self.account {
            Some(_) => VerbError::FleetUnread,
            None => VerbError::NoAccount,
        })?;
        let Some(record) = self.state.vaults.get_mut(vault) else {
            return Err(VerbError::NotRunning);
        };
        let mut asked_again: Vec<Source> = Vec::new();
        for (account, _) in readers.others().iter() {
            let source = Source::Account(Box::new(*account));
            if source.answers_for(&owner, &readers)
                && record.declined_from.remove(&account_id(account)).is_some()
            {
                asked_again.push(source);
            }
        }
        if !asked_again.is_empty() {
            let slot = self.slot(vault);
            slot.problems.retain(|(_, problem)| {
                !matches!(problem, SyncProblem::PeerCopyRefused {
                    owner,
                    kind: RefusalKind::KdfDeclined,
                } if asked_again.iter().any(|source| source.answers_for(owner, &readers)))
            });
            slot.dirty = true;
            self.state_changed();
        }
        Ok(())
    }

    /// Vouches for `doc` as `vault`'s document on the client's word, as if
    /// this device had made it: what it holds may be published before any
    /// peer's copy has merged. Only while the client's list syncs `vault`
    /// on `doc` and the core holds it there: a word given about one
    /// document never lands on another.
    fn establish(&mut self, vault: &VaultId, doc: DocId) -> Result<(), VerbError> {
        if self.wanted_doc(vault) != Some(doc) {
            return Err(VerbError::NoDoc);
        }
        // The wait may be for the document the vault moves to, which this
        // word isn't about.
        if self.synced_record_waits(vault, IndexSays::MovedOn) {
            return Err(VerbError::MovedOn);
        }
        if self.synced_record_waits(vault, IndexSays::Unread) {
            return Err(VerbError::FleetUnread);
        }
        let record = self
            .state
            .vaults
            .get_mut(vault)
            .filter(|r| r.doc == Some(doc))
            .ok_or(VerbError::NoDoc)?;
        if record.proof != Proof::Proved {
            record.proof = Proof::Proved;
            self.state_changed();
            self.slot(vault).dirty = true;
        }
        Ok(())
    }

    /// The document `vault` is on, whether or not its sync is switched on:
    /// the client's list's, else the record's, else the one its slot runs.
    fn vault_doc(&self, vault: &VaultId) -> Option<DocId> {
        self.desired
            .as_ref()
            .and_then(|d| d.get(vault))
            .and_then(|w| w.doc)
            .or_else(|| self.state.vaults.get(vault).and_then(|r| r.doc))
            .or_else(|| match self.slots.get(vault).map(|s| s.phase) {
                Some(
                    SlotPhase::Starting(doc)
                    | SlotPhase::Running(doc)
                    | SlotPhase::Waiting { doc, .. }
                    | SlotPhase::NeedsPairing(doc)
                    | SlotPhase::Leaving(doc)
                    | SlotPhase::Removing(doc),
                ) => Some(doc),
                _ => None,
            })
    }

    /// Whether `tombstone` is kept already or there is room to keep it,
    /// with a place held for each other vault whose release waits.
    fn has_room_for(&self, tombstone: &Tombstone) -> bool {
        let held = self
            .releases
            .keys()
            .filter(|vault| **vault != tombstone.vault)
            .count();
        self.state.tombstones.contains(tombstone)
            || self.state.tombstones.len() + held < MAX_TOMBSTONES
    }

    fn remove(&mut self, vault: &VaultId, reply: Reply<Removal>) {
        // A pairing still running for the vault lets its document go.
        self.pairings.remove(vault);
        // So does a release still waiting to be heard.
        if let Some(pending) = self.releases.remove(vault) {
            let _ = pending.reply.send(Err(VerbError::Superseded));
        }
        let doc = self.vault_doc(vault);
        if let Some(desired) = self.desired.as_mut() {
            desired.remove(vault);
        }
        let Some(doc) = doc else {
            if self.state.vaults.remove(vault).is_some() {
                self.state_changed();
            }
            self.remove_slot(vault);
            self.board.clear_vault(vault);
            let _ = reply.send(Ok(Removal::Done));
            return;
        };
        let tombstone = Tombstone {
            vault: vault.clone(),
            doc,
        };
        if !self.state.tombstones.contains(&tombstone) {
            if !self.has_room_for(&tombstone) {
                let _ = reply.send(Err(VerbError::TooManyRemovals));
                return;
            }
            self.state.tombstones.insert(tombstone);
            self.state_changed();
        }
        let generation = self.next_generation();
        let unavailable = self.node_unavailable().is_some();
        let slot = self.slot(vault);
        slot.generation = generation;
        slot.busy = false;
        slot.merging = false;
        slot.phase = SlotPhase::Removing(doc);
        if unavailable {
            let _ = reply.send(Ok(Removal::Pending));
        } else {
            slot.removals.push(reply);
        }
    }

    /// Leaves the node, bound or binding, for `next`: the bound one, for the
    /// caller to shut down.
    fn leave_node(&mut self, next: Node<B::Transport>) -> Option<RunningNode<B::Transport>> {
        self.node_generation += 1;
        match std::mem::replace(&mut self.node, next) {
            Node::Bound { mut running, .. } => {
                // Bound without a turn: it takes one now if it can, so the
                // next node waits for this one too.
                if running.turn.is_none() {
                    running.turn = Arc::clone(&self.stores).try_lock_owned().ok();
                }
                Some(running)
            }
            _ => None,
        }
    }

    fn suspend(&mut self) {
        if let Some(running) = self.leave_node(Node::Suspended) {
            tokio::spawn(running.shut_down());
        }
        for waiter in self.node_waiters.drain(..) {
            let _ = waiter.send(Err(VerbError::NodeUnavailable(WaitReason::Suspended)));
        }
        // Nobody can be asked while the node is down; asked again, a
        // release is written afresh on the node bound next.
        for (_, pending) in std::mem::take(&mut self.releases) {
            let _ = pending
                .reply
                .send(Err(VerbError::NodeUnavailable(WaitReason::Suspended)));
        }
        // The next bind reads this device's keys afresh.
        answer_all(std::mem::take(&mut self.keys_waiters));
        self.drop_source = true;
        self.reset_sessions();
    }

    fn stop(&mut self, reply: Option<oneshot::Sender<()>>) {
        let running = self.leave_node(Node::ShutDown);
        self.stopped = true;
        self.fail_requests(VerbError::ShutDown);
        for waiter in self.node_waiters.drain(..) {
            let _ = waiter.send(Err(VerbError::ShutDown));
        }
        for waiter in self.keys_waiters.drain(..) {
            let _ = waiter.send(Err(VerbError::ShutDown));
        }
        for slot in self.slots.values_mut() {
            for removal in slot.removals.drain(..) {
                let _ = removal.send(Ok(Removal::Pending));
            }
        }
        for (_, pending) in std::mem::take(&mut self.releases) {
            let _ = pending.reply.send(Err(VerbError::ShutDown));
        }
        self.snapshot();
        let dir = self.config.state_dir.clone();
        let persister = self.persister.clone();
        let deadline = self.config.tunables.shutdown_deadline;
        let board = Arc::clone(&self.board);
        tokio::spawn(async move {
            // The state first, with a deadline of its own: what the client
            // vouched for must survive a transport that's slow to stop.
            let write = tokio::task::spawn_blocking(move || persister.flush(&dir));
            let _ = tokio::time::timeout(deadline, write).await;
            if let Some(running) = running {
                let _ = tokio::time::timeout(deadline, running.shut_down()).await;
            }
            board.set_node(NodeStatus {
                phase: NodePhase::ShutDown,
                problems: Vec::new(),
            });
            if let Some(reply) = reply {
                let _ = reply.send(());
            }
        });
        self.state_dirty = false;
    }

    /// Every session goes back to the start; their operations' results
    /// will be stale.
    fn reset_sessions(&mut self) {
        let generation = self.next_generation();
        for slot in self.slots.values_mut() {
            slot.generation = generation;
            slot.busy = false;
            slot.merging = false;
            slot.phase = match slot.phase {
                SlotPhase::Removing(doc) => SlotPhase::Removing(doc),
                _ => SlotPhase::Off,
            };
            for peer in slot.peers.values_mut() {
                peer.connected = false;
            }
        }
        if let Some(account) = self.account.as_mut() {
            account.generation = generation;
            account.busy = false;
            account.fetching = None;
            account.dirty = true;
            account.phase = FleetPhase::Closed;
            account.answers = DocAnswers::default();
            self.account_version += 1;
        }
        self.rounds_finished.clear();
        self.reset_friend_sessions(generation);
        // The next node opens nothing it isn't asked to.
        self.serving = None;
    }

    /// The node is gone. Another is bound at once the first time, or if this
    /// one had lasted. Otherwise each waits longer than the last.
    fn node_lost(&mut self) {
        if let Node::Bound { running, .. } = &self.node
            && running.bound_at.elapsed() >= self.config.tunables.node_steady_after
        {
            self.quick_losses = 0;
        }
        self.unbind();
        if let Some(waits) = self.quick_losses.checked_sub(1) {
            let delay = backoff(&self.config.tunables, waits, b"node");
            self.wait_to_bind(WaitReason::BindFailed, delay);
        }
        self.quick_losses = self.quick_losses.saturating_add(1);
        self.node_attempt += 1;
        self.line(None, ActivityKind::NodeLost, None, None, None);
    }

    /// Shuts the node down and starts the sessions over: the next reconcile
    /// binds it again, reading its identity afresh.
    fn unbind(&mut self) {
        if let Some(running) = self.leave_node(Node::Unbound) {
            tokio::spawn(running.shut_down());
        }
        answer_all(std::mem::take(&mut self.keys_waiters));
        self.drop_source = true;
        self.reset_sessions();
    }

    /// The loop panicked: start the sessions over, keeping what the client
    /// said and what the state file holds.
    fn recover(&mut self) {
        self.node_problems.insert(NodeProblem::Restarted);
        if matches!(self.node, Node::Binding { .. }) {
            self.node_generation += 1;
            self.node = Node::Unbound;
            answer_all(std::mem::take(&mut self.keys_waiters));
        }
        self.reset_sessions();
        self.line(None, ActivityKind::Restarted, None, None, None);
        let _ = catch_unwind(AssertUnwindSafe(|| {
            self.reconcile(Instant::now());
            self.publish();
        }));
    }

    // ---- transport events and timers -----------------------------------

    fn vault_running(&self, doc: DocId) -> Option<VaultId> {
        self.slots
            .iter()
            .find(|(_, s)| s.phase == SlotPhase::Running(doc))
            .map(|(v, _)| v.clone())
    }

    /// Something happened to the account's fleet document.
    fn account_event(&mut self, event: &DocEvent) {
        let Some(account) = self.account.as_mut() else {
            return;
        };
        let after = self.config.tunables.not_served_after;
        let before = account.no_longer_served_by(after);
        account.answers.note(event, Instant::now(), after);
        if account.no_longer_served_by(after) != before {
            self.account_version += 1;
        }
        if matches!(
            event,
            DocEvent::EntriesChanged
                | DocEvent::ContentReady
                | DocEvent::NeighborUp(_)
                | DocEvent::SyncFinished {
                    end: RoundEnd::Synced,
                    ..
                }
        ) {
            account.dirty = true;
        }
    }

    /// Keeps when `doc`'s first round with a peer finished.
    fn note_round(&mut self, doc: DocId, event: &DocEvent) {
        if let DocEvent::SyncFinished {
            end: RoundEnd::Synced,
            ..
        } = event
        {
            self.rounds_finished.entry(doc).or_insert(self.generations);
        }
    }

    fn event(&mut self, event: TransportEvent) {
        let (doc, event) = match event {
            TransportEvent::NodeLost => return self.node_lost(),
            TransportEvent::Doc { doc, event } => (doc, event),
        };
        self.note_round(doc, &event);
        if self.account.as_ref().is_some_and(|a| a.config.doc == doc) {
            return self.account_event(&event);
        }
        if self.is_a_friendships(doc) {
            if matches!(
                event,
                DocEvent::EntriesChanged
                    | DocEvent::ContentReady
                    | DocEvent::NeighborUp(_)
                    | DocEvent::SyncFinished {
                        end: RoundEnd::Synced,
                        ..
                    }
            ) {
                self.friendship_changed(doc);
            }
            return;
        }
        let Some(vault) = self.vault_running(doc) else {
            return;
        };
        let now = Instant::now();
        let now_ms = self.now_ms();
        let peer = match &event {
            DocEvent::NeighborUp(p) | DocEvent::NeighborDown(p) => Some(*p),
            DocEvent::SyncFinished { peer, .. } => Some(*peer),
            DocEvent::EntriesChanged | DocEvent::ContentReady => None,
        };
        let slot = self.slot(&vault);
        let mut line = None;
        match event {
            DocEvent::EntriesChanged | DocEvent::ContentReady => slot.dirty = true,
            DocEvent::NeighborUp(p) => {
                let state = slot.peers.entry(p).or_default();
                state.connected = true;
                state.came_back = true;
                slot.dirty = true;
                line = Some(ActivityKind::PeerUp);
            }
            DocEvent::NeighborDown(p) => {
                slot.peers.entry(p).or_default().connected = false;
                line = Some(ActivityKind::PeerDown);
            }
            DocEvent::SyncFinished {
                peer: p,
                end: RoundEnd::Synced,
            } => {
                let state = slot.peers.entry(p).or_default();
                state.failures = 0;
                state.failing_since = None;
                slot.clear(ProblemKey::RoundsFailing(p));
                slot.dirty = true;
            }
            DocEvent::SyncFinished {
                peer: p,
                end: RoundEnd::NotServed | RoundEnd::Failed,
            } => {
                let state = slot.peers.entry(p).or_default();
                state.failures = state.failures.saturating_add(1);
                state.failing_since.get_or_insert((now, now_ms));
                line = Some(ActivityKind::RoundFailed);
            }
        }
        if let Some(kind) = line {
            self.line(
                Some(&vault),
                kind,
                peer.map(|p| redact::id_prefix(&p.0)),
                None,
                None,
            );
        }
    }

    /// The soonest future time something falls due. A time already past
    /// is left out: the pass that just ran did what it could with it, and
    /// what's left waits on an input, never on the clock.
    fn next_wake(&self, now: Instant) -> Instant {
        let mut wake = self.next_safety_tick;
        let mut consider = |at: Instant| {
            if at > now {
                wake = wake.min(at);
            }
        };
        if let Some(at) = self.network_due {
            consider(at);
        }
        for pending in self.releases.values() {
            if let Some(deadline) = pending.phase.deadline() {
                consider(deadline);
            }
        }
        if let Node::Waiting { retry_at, .. } = self.node {
            consider(retry_at);
        }
        if self.serving.is_some()
            && let Some(left) = self.serve_window_left()
        {
            consider(now + left);
        }
        if let Some(account) = &self.account {
            if let FleetPhase::Waiting { retry_at } = account.phase {
                consider(retry_at);
            }
            if let Some(at) = account.read_retry_at {
                consider(at);
            }
            if account.wants_read(now)
                && let Some(at) =
                    (account.reads_left).next_refill(self.config.tunables.fleet_read_rate())
            {
                consider(at);
            }
        }
        for at in self.friendship_wakes() {
            consider(at);
        }
        for slot in self.slots.values() {
            if let SlotPhase::Waiting { retry_at, .. } = slot.phase {
                consider(retry_at);
            }
            for peer in slot.peers.values() {
                if let Some((since, _)) = peer.failing_since {
                    consider(since + self.config.tunables.rounds_failing_after);
                }
            }
            for budget in slot.memo.budgets.values() {
                if let Some(at) = budget.next_refill(self.config.tunables.derive_rate()) {
                    consider(at);
                }
            }
            for at in slot.memo.wait_ends() {
                consider(at);
            }
            if let Some(at) = slot.claim_due {
                consider(at);
            }
        }
        wake
    }

    fn timer(&mut self, now: Instant) {
        self.hear_releases();
        self.expire_releases(now);
        self.check_serve_window();
        if self.network_due.is_some_and(|at| at <= now) {
            self.network_due = None;
            self.network_changed(now);
        }
        if self.next_safety_tick <= now {
            self.next_safety_tick = now + self.config.tunables.safety_tick;
            self.mark_all_dirty();
            self.dirty_friend_sessions();
            if let Some(account) = self.account.as_mut() {
                account.dirty = true;
            }
            if self
                .node_problems
                .contains(&NodeProblem::StateFileUnwritable)
            {
                self.state_dirty = true;
            }
        }
        let tunables = self.config.tunables.clone();
        for slot in self.slots.values_mut() {
            for budget in slot.memo.budgets.values_mut() {
                if budget
                    .next_refill(tunables.derive_rate())
                    .is_some_and(|at| at <= now)
                {
                    budget.refill(tunables.derive_rate(), now);
                    slot.dirty = true;
                }
            }
            slot.dirty |= slot.memo.waits_ended(now);
        }
    }

    fn network_changed(&mut self, now: Instant) {
        if let Some((transport, _)) = self.bound() {
            tokio::spawn(async move { transport.network_change().await });
        }
        if let Node::Waiting { reason, .. } = self.node
            && matches!(reason, WaitReason::Offline | WaitReason::BindFailed)
        {
            self.node = Node::Waiting {
                reason,
                retry_at: now,
            };
            self.node_attempt = 0;
        }
        for slot in self.slots.values_mut() {
            if let SlotPhase::Waiting { doc, reason, .. } = slot.phase
                && matches!(reason, WaitReason::Offline | WaitReason::OpenFailed)
            {
                slot.phase = SlotPhase::Waiting {
                    doc,
                    reason,
                    retry_at: now,
                };
                slot.open_attempt = 0;
            }
            slot.dirty = true;
        }
    }

    // ---- the reconcile ---------------------------------------------------

    fn reconcile(&mut self, now: Instant) {
        if self.stopped {
            return;
        }
        let needs_node = !self.state.tombstones.is_empty()
            || !self.requests.is_empty()
            || !self.node_waiters.is_empty()
            || self.account.is_some()
            || self
                .slots
                .keys()
                .any(|vault| self.wanted_doc(vault).is_some());
        match self.node {
            Node::Unbound if needs_node => self.start_bind(),
            Node::Waiting { retry_at, .. } if needs_node && retry_at <= now => self.start_bind(),
            _ => {}
        }
        if self.bound().is_some() {
            for request in std::mem::take(&mut self.requests) {
                self.run_request(request);
            }
        }
        self.reconcile_account(now);
        self.reconcile_friends(now);
        let vaults: Vec<VaultId> = self.slots.keys().cloned().collect();
        for vault in vaults {
            self.reconcile_vault(&vault, now);
        }
        self.reconcile_claims(now);
        // Last, so that it sees what this pass has written.
        self.reread_own_writes(now);
    }

    fn reconcile_vault(&mut self, vault: &VaultId, now: Instant) {
        let wanted = self.wanted_doc(vault);
        // A removal needs only the node; anything else needs this device's
        // keys too.
        let bound_at_all = self.bound().is_some();
        let bound = self.enrolled().is_some();
        let Some(slot) = self.slots.get_mut(vault) else {
            return;
        };
        if !matches!(slot.phase, SlotPhase::Running(_)) {
            for decision in slot.decisions.drain(..) {
                decision.verdict.fail(VerbError::NotRunning);
            }
        }
        if slot.busy {
            return;
        }
        match (slot.phase, wanted) {
            (SlotPhase::Removing(doc), _) => {
                if bound_at_all {
                    self.start_drop(vault, doc);
                }
            }
            (SlotPhase::Running(doc), Some(w)) if w == doc => {
                if slot.dirty {
                    self.start_round(vault, doc);
                }
            }
            (SlotPhase::Running(doc) | SlotPhase::Starting(doc), _) => {
                self.start_leave(vault, doc);
            }
            (SlotPhase::Waiting { retry_at, doc, .. }, Some(w)) => {
                if (retry_at <= now || w != doc) && bound {
                    self.start_open(vault, w);
                }
            }
            (SlotPhase::NeedsPairing(doc), Some(w)) => {
                if w != doc && bound {
                    self.start_open(vault, w);
                }
            }
            (SlotPhase::Off, Some(w)) => {
                if bound {
                    self.start_open(vault, w);
                }
            }
            (SlotPhase::Waiting { .. } | SlotPhase::NeedsPairing(_), None) => {
                slot.phase = SlotPhase::Off;
            }
            (SlotPhase::Leaving(_), _) | (SlotPhase::Off, None) => {}
        }
    }

    // ---- the account's fleet document ----------------------------------

    fn reconcile_account(&mut self, now: Instant) {
        let Some((transport, _)) = self.bound() else {
            return;
        };
        let reads = self.config.tunables.fleet_read_rate();
        let Some(account) = self.account.as_mut() else {
            return;
        };
        if account.busy {
            return;
        }
        let read_due = account.wants_read(now) && account.reads_left.available(reads, now);
        match account.phase {
            FleetPhase::Closed => self.start_fleet_open(transport),
            FleetPhase::Waiting { retry_at } if retry_at <= now => {
                self.start_fleet_open(transport);
            }
            FleetPhase::Open if read_due => self.start_fleet_read(transport, now),
            FleetPhase::Open
            | FleetPhase::Opening
            | FleetPhase::Missing
            | FleetPhase::Waiting { .. } => {}
        }
    }

    fn start_fleet_open(&mut self, transport: Arc<B::Transport>) {
        let generation = self.next_generation();
        let Some(account) = self.account.as_mut() else {
            return;
        };
        account.generation = generation;
        account.busy = true;
        account.phase = FleetPhase::Opening;
        self.account_version += 1;
        let doc = account.config.doc;
        let timeout = self.config.tunables.transport_call_timeout;
        let me = self.me.clone();
        tokio::spawn(async move {
            let result = tokio::time::timeout(timeout, transport.open_doc(doc))
                .await
                .unwrap_or(Err(TransportError::Failed));
            Self::send(&me, Input::FleetOpened { generation, result });
        });
    }

    fn fleet_opened(&mut self, generation: u64, result: Result<(), TransportError>) {
        if result == Err(TransportError::NodeLost) {
            return self.account_call_lost(generation);
        }
        let tunables = self.config.tunables.clone();
        let Some(account) = self.account.as_mut().filter(|a| a.generation == generation) else {
            return;
        };
        account.busy = false;
        account.phase = match result {
            Ok(()) => {
                account.attempt = 0;
                account.dirty = true;
                FleetPhase::Open
            }
            Err(TransportError::DocMissing) => FleetPhase::Missing,
            Err(_) => FleetPhase::Waiting {
                retry_at: account.back_off(&tunables),
            },
        };
        self.account_version += 1;
    }

    /// A call on the account's document begun at `generation` ended because
    /// its node was lost. One begun on a node already gone, before a reset
    /// started the sessions over, says nothing of the node now.
    fn account_call_lost(&mut self, generation: u64) {
        if self
            .account
            .as_ref()
            .is_some_and(|a| a.generation == generation)
        {
            self.node_lost();
        }
    }

    fn start_fleet_read(&mut self, transport: Arc<B::Transport>, now: Instant) {
        let generation = self.next_generation();
        // Every fleet write sealed has landed in the store, so this read
        // lists them all.
        // (The actor's own handle is the only one left.)
        let written = Arc::strong_count(&self.fleet_writes) == 1;
        let kept: Vec<FleetEntry> = match (&self.account, &self.state.fleet) {
            (
                Some(AccountSlot {
                    kept_over_cap: Some(kept),
                    ..
                }),
                _,
            ) => kept.clone(),
            (Some(account), Some(fleet)) if fleet.doc == account.config.doc => {
                fleet.kept.iter().cloned().collect()
            }
            _ => Vec::new(),
        };
        // The writers the account already knows: the roster's, those of
        // what was kept, and this node.
        let known: BTreeSet<AuthorId> = self
            .roster
            .iter()
            .flat_map(|roster| roster.devices().iter().map(|d| AuthorId(d.author_id())))
            .chain(kept.iter().map(|e| AuthorId(e.author)))
            .chain(std::iter::once(transport.author_id()))
            .collect();
        // A read that found no enrolment of this device, as a first read
        // can before the document's entries have arrived, or missed some,
        // hasn't read the account's roster.
        let me = transport.author_id();
        let names_me = self.roster.as_ref().is_some_and(|roster| {
            roster
                .devices()
                .iter()
                .any(|d| AuthorId(d.author_id()) == me)
        });
        let tunables = &self.config.tunables;
        let (call_timeout, deadline) = (
            tunables.transport_call_timeout,
            tunables.fleet_read_deadline,
        );
        let patience = tunables.fleet_fetch_patience;
        let reads = tunables.fleet_read_rate();
        let Some(account) = self.account.as_mut() else {
            return;
        };
        account.generation = generation;
        if account.own_writes != OwnWrites::Read {
            account.own_writes = if written {
                OwnWrites::BeingRead
            } else {
                OwnWrites::Unread
            };
        }
        account.knows_roster |= names_me && account.read.is_some() && account.missed_nothing();
        account.busy = true;
        account.dirty = false;
        account.read_retry_at = None;
        account.reads_left.take(reads, now);
        let first = account
            .waited_for
            .iter()
            .copied()
            .chain(std::iter::once(transport.author_id()))
            .collect();
        let input = ReadInput {
            config: account.config.clone(),
            kept,
            known,
            knows_roster: account.knows_roster,
            first,
            fetching: account.fetching.take().unwrap_or_else(|| {
                let me = self.me.clone();
                Fetching::telling(move || Self::send(&me, Input::FleetEntryArrived))
            }),
            call_timeout,
            patience,
            deadline,
            allowances: fleet::Allowances {
                writer: tunables.fleet_writer_allowance,
                others: tunables.fleet_others_allowance,
            },
            verified: Arc::clone(&account.verified),
        };
        let key = Arc::clone(&input.config.fleet_key);
        let me = self.me.clone();
        tokio::spawn(async move {
            let result = fleet::read(transport, input).await.map(Box::new);
            Self::send(
                &me,
                Input::FleetRead {
                    generation,
                    key,
                    result,
                },
            );
        });
    }

    /// While a read runs, it takes the entry itself or leaves word of it
    /// ([`Fetching::has_arrivals`]).
    fn fleet_entry_arrived(&mut self) {
        if let Some(account) = self.account.as_mut()
            && account
                .fetching
                .as_ref()
                .is_some_and(Fetching::has_arrivals)
        {
            account.dirty = true;
        }
    }

    /// What of the account's read, beside its roster, a vault's publishing
    /// turns on: how the vaults stand in it, and whether it moves on.
    fn standing_to_publish(&self) -> (BTreeSet<(FleetVaultId, DocId)>, bool) {
        (self.standing_entries(), self.moving_on().is_some())
    }

    fn fleet_read(
        &mut self,
        generation: u64,
        key: Arc<FleetKey>,
        result: Result<Box<ReadOutcome>, ReadFailure>,
    ) {
        if matches!(
            result,
            Err(ReadFailure::Transport(TransportError::NodeLost))
        ) {
            return self.account_call_lost(generation);
        }
        let now_ms = self.now_ms();
        let tunables = self.config.tunables.clone();
        let standing_before = self.standing_to_publish();
        // A vault held because the last read missed entries is freed, or
        // moved on, only by what a later read says of it.
        let missed_before = self.complete_read().is_none();
        let board = Arc::clone(&self.board);
        let Some(account) = self.account.as_mut().filter(|a| a.generation == generation) else {
            return;
        };
        account.busy = false;
        self.account_version += 1;
        let outcome = match result {
            Ok(outcome) => *outcome,
            Err(ReadFailure::Transport(TransportError::DocMissing)) => {
                account.phase = FleetPhase::Missing;
                return;
            }
            Err(failure) => {
                // A mismatch takes nothing: neither what was kept nor the
                // roster changes until the account is named as it was.
                if failure == ReadFailure::Mismatch {
                    account.problems.insert(AccountProblem::Mismatch);
                }
                account.read_retry_at = Some(account.back_off(&tunables));
                return;
            }
        };
        account.problems.remove(&AccountProblem::Mismatch);
        if outcome.overflowed.any() {
            account.problems.insert(AccountProblem::TooManyEntries);
        } else {
            account.problems.remove(&AccountProblem::TooManyEntries);
        }
        if outcome.incomplete() {
            account.problems.insert(AccountProblem::Incomplete);
            account.read_retry_at = Some(account.back_off(&tunables));
        } else {
            account.problems.remove(&AccountProblem::Incomplete);
            account.attempt = 0;
        }
        if outcome.fetching.has_arrivals() {
            account.dirty = true;
        }
        log_over_allowance(&board, &mut account.over_allowance, &outcome, now_ms);
        account.fetching = Some(outcome.fetching);
        account.missed = outcome.missed;
        account.overflowed = outcome.overflowed;
        account.listing = Arc::new(outcome.listing);
        account.last_read_ms = Some(now_ms);
        let read = outcome.read;
        let fits = FleetRecord::fits(&read.kept);
        account.kept_over_cap = if fits {
            account.problems.remove(&AccountProblem::KeptTooLarge);
            None
        } else {
            account.problems.insert(AccountProblem::KeptTooLarge);
            Some(read.kept.clone())
        };
        let doc = account.config.doc;
        let roster = Arc::new(read.view.roster.clone());
        // The first read since the account was named may free, or move on,
        // vaults that waited for it.
        let first_read = account.read.is_none();
        // An id this device handed out is the vault's to index under only
        // until a read shows it indexed: from then on it is the index's to
        // say, and a later write-off stops the vault like any other.
        for record in self.state.vaults.values_mut() {
            if record
                .to_index
                .is_some_and(|id| read.view.vaults.iter().any(|v| v.vault_id == id))
            {
                record.to_index = None;
                self.state_dirty = true;
            }
        }
        account.read = Some((Arc::new(read), key));
        account.read_generation = generation;
        if account.own_writes == OwnWrites::BeingRead {
            account.own_writes = OwnWrites::Read;
        }
        if fits && let Some(fleet) = self.state.fleet.as_mut().filter(|f| f.doc == doc) {
            let kept = account
                .read
                .as_ref()
                .map(|(r, _)| r.kept.iter().cloned().collect())
                .unwrap_or_default();
            if fleet.kept != kept {
                fleet.kept = kept;
                self.state_dirty = true;
            }
        }
        if self.roster.as_deref() != Some(&*roster) {
            self.roster = Some(roster);
            self.mark_all_dirty();
        } else if first_read || missed_before || self.standing_to_publish() != standing_before {
            self.mark_all_dirty();
        }
        self.follow_if_moved();
        self.serve_previous();
        self.restate_removals();
        self.finish_releases(generation);
    }

    /// The vault index's entries the account's latest fleet read signs at
    /// their vault's current epoch, as (vault id in the account, document).
    /// A local vault's document has standing, so this device may publish
    /// to it before any peer's copy has merged there, when one of these
    /// names it as the vault the client's list names by that id
    /// ([`Self::has_standing`]). Derived from each read, never stored: a
    /// document an epoch has moved on from loses it.
    ///
    /// A read that missed entries (incomplete, or too many to list) gives
    /// none: an epoch that moved the vault on may be among those missed.
    fn standing_entries(&self) -> BTreeSet<(FleetVaultId, DocId)> {
        self.standing().collect()
    }

    /// Whether `vault`'s document `doc` has standing: the latest complete
    /// read signs it at the current epoch of the vault the client's list
    /// names for `vault` by its id in the account. A vault the list names
    /// no id for has none, so a client that maps a vault onto another
    /// vault's document can't publish there unproved.
    fn has_standing(&self, vault: &VaultId, doc: DocId) -> bool {
        self.wanted_fleet_vault(vault).is_some_and(|fleet_vault| {
            self.standing()
                .any(|standing| standing == (fleet_vault, doc))
        })
    }

    /// What the account's latest read says of publishing `vault` to `doc`:
    /// moved on if it indexes the vault, by the id the client's list names,
    /// on another document (a re-key moved it on, and `doc` a removed
    /// device may still read gets nothing more). From the latest read,
    /// complete or not: an account-signed epoch elsewhere is enough to
    /// stop. A read that missed entries (the first of a document just
    /// moved to, before its writers are known, or one over the listing
    /// cap) may have missed that epoch, so a vault the list names an id for
    /// publishes on one only where it indexes the vault on `doc`. Until the
    /// first read, and while no account is named at all, such a vault
    /// waits: there is no read to say it hasn't moved. A complete read that
    /// doesn't index the id the list names at all stops it, until a read
    /// indexes the id again: a move wrote the vault off, and `doc` may be
    /// one a removed device still reads. The id this device handed out for
    /// the vault on `doc`, not indexed yet, is the one exception: the vault
    /// publishes as it did before it was named, though like any named
    /// vault it waits while there is no read, the account is moving or the
    /// read missed entries.
    fn index_says(&self, vault: &VaultId, doc: DocId) -> IndexSays {
        match self
            .account
            .as_ref()
            .and_then(|account| account.read.as_ref())
        {
            Some((read, _)) if self.indexed_elsewhere(read, vault, doc).is_some() => {
                IndexSays::MovedOn
            }
            // The account is moving: the read being left may not say where it
            // keeps the vault now, and a removal may have re-keyed it.
            Some(_) if self.moving_on().is_some() && self.wanted_fleet_vault(vault).is_some() => {
                IndexSays::Unread
            }
            Some((read, _))
                if self.wanted_fleet_vault(vault).is_some()
                    && self.complete_read().is_none()
                    && self.named_fleet_vault_on(read, vault, doc).is_none() =>
            {
                IndexSays::Unread
            }
            None if self.wanted_fleet_vault(vault).is_some() => IndexSays::Unread,
            // A complete read that doesn't index the vault's id at all, nor
            // is it the id this device handed out to index it under: a move
            // wrote it off, and the document may be one a removed device
            // still reads.
            Some((read, _))
                if self.wanted_fleet_vault(vault).is_some_and(|named| {
                    !read.view.vaults.iter().any(|v| v.vault_id == named)
                        && self.to_index(vault, doc) != Some(named)
                }) =>
            {
                IndexSays::NotIndexed
            }
            _ => IndexSays::Publish,
        }
    }

    /// The epoch the latest read indexes `vault` at on `doc`, by the id the
    /// list names it by if it names one, where that read says `index` of the
    /// document: none if anything speaks against it.
    fn committed_epoch(
        &self,
        vault: &VaultId,
        doc: DocId,
        index: IndexSays,
    ) -> Option<CommittedEpoch> {
        if index != IndexSays::Publish {
            return None;
        }
        let (read, _) = self.account.as_ref()?.read.as_ref()?;
        let named = self.wanted_fleet_vault(vault);
        let vault = (read.view.vaults.iter())
            .find(|v| v.doc_id == doc.0 && named.is_none_or(|named| v.vault_id == named))?;
        Some(CommittedEpoch {
            binding: vault.binding(),
            checks: vault.checks,
        })
    }

    /// The documents the latest read indexes the list's vaults on, by the
    /// ids it names them by: among them, a re-keyed vault's new document
    /// before this device takes it up.
    fn indexed_docs(&self) -> Vec<DocId> {
        let named: BTreeSet<FleetVaultId> = self
            .desired
            .iter()
            .flat_map(|desired| desired.values())
            .filter_map(|wanted| wanted.fleet_vault)
            .collect();
        self.account
            .as_ref()
            .and_then(|account| account.read.as_ref())
            .map(|(read, _)| {
                read.view
                    .vaults
                    .iter()
                    .filter(|v| named.contains(&v.vault_id))
                    .map(|v| DocId(v.doc_id))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Whether `read` says the account moved `vault` off `doc`: it indexes
    /// the vault, by the id the client's list names, on another document,
    /// or, whether or not the list names it, a re-key claims a move from
    /// `doc`. The claim alone, unproven, fails safe: the document is shared
    /// with no one, and the vault isn't let go as one nobody indexes.
    fn moved_elsewhere(&self, read: &FleetRead, vault: &VaultId, doc: DocId) -> bool {
        self.indexed_elsewhere(read, vault, doc).is_some()
            || moved_off(&read.view, &doc.0).is_some()
    }

    /// The vault `read` indexes, by the id the client's list names `vault`
    /// by, on a document other than `doc`.
    fn indexed_elsewhere<'r>(
        &self,
        read: &'r FleetRead,
        vault: &VaultId,
        doc: DocId,
    ) -> Option<&'r FleetVault> {
        let named = self.wanted_fleet_vault(vault)?;
        read.view
            .vaults
            .iter()
            .find(|v| v.vault_id == named && DocId(v.doc_id) != doc)
    }

    fn standing(&self) -> impl Iterator<Item = (FleetVaultId, DocId)> + '_ {
        self.complete_read().into_iter().flat_map(|read| {
            read.view
                .vaults
                .iter()
                .map(|vault| (vault.vault_id, DocId(vault.doc_id)))
        })
    }

    /// The vault's id in the account, as the client's list names it.
    fn wanted_fleet_vault(&self, vault: &VaultId) -> Option<FleetVaultId> {
        self.desired.as_ref()?.get(vault)?.fleet_vault
    }

    /// The endpoints of the other current devices that may hold `doc` as a
    /// vault's document, by the latest fleet read ([`FleetVault::holders`]): a
    /// vault join dials them as well as its ticket's peers, as a ticket names
    /// only the device that made it, which may be this one. None for a
    /// document no vault in the read syncs through, or before a read.
    fn may_hold_doc(&self, doc: Option<DocId>) -> Vec<NodeId> {
        let (Some(read), Some((_, me))) = (self.latest_read(), self.enrolled()) else {
            return Vec::new();
        };
        let mut holders: BTreeSet<FleetDeviceId> = (read.view.vaults.iter())
            .filter(|vault| doc.is_some_and(|doc| vault.doc_id == doc.0))
            .flat_map(FleetVault::holders)
            .collect();
        holders.remove(&me.device_id());
        (read.view.devices.iter())
            .filter(|device| holders.contains(&device.enrolment.device_id()))
            .map(|device| NodeId(device.enrolment.endpoint_id()))
            .collect()
    }

    /// The account's latest fleet read, whatever it missed: what the room
    /// left in the account is counted from ([`room_in`]).
    fn latest_read(&self) -> Option<&FleetRead> {
        self.account
            .as_ref()
            .and_then(|account| account.read.as_ref())
            .map(|(read, _)| read.as_ref())
    }

    /// The account's latest fleet read, unless it missed entries
    /// (incomplete, or too many to list): what it says of an epoch or the
    /// roster may be what the missed entries changed.
    fn complete_read(&self) -> Option<&FleetRead> {
        self.account
            .as_ref()
            .filter(|account| {
                !account.problems.contains(&AccountProblem::Incomplete)
                    && !account.problems.contains(&AccountProblem::TooManyEntries)
            })
            .and_then(|account| account.read.as_ref())
            .map(|(read, _)| read.as_ref())
    }

    /// [`AccountStatus::yet_to_follow`].
    fn yet_to_follow(&self) -> Option<Vec<keys_account::fleet::DeviceId>> {
        let read = self.complete_read()?;
        let (_, me) = self.enrolled()?;
        if read.view.epoch.is_none() {
            // The account's first document, which no move made, so nobody is
            // behind; unless this device took up a move to it, whose record
            // this read is then missing.
            let took_up = self.state.fleet.as_ref()?.accepted_epoch.is_some();
            return (!took_up).then(Vec::new);
        }
        let mut waiting = read.view.yet_to_follow();
        waiting.retain(|device| *device != me.device_id());
        Some(waiting)
    }

    fn account_status(&self) -> AccountStatus {
        let Some(account) = &self.account else {
            return AccountStatus::none();
        };
        let phase = match account.phase {
            FleetPhase::Open => AccountPhase::Open,
            FleetPhase::Missing => AccountPhase::Missing,
            FleetPhase::Waiting { .. } => AccountPhase::Waiting,
            FleetPhase::Closed | FleetPhase::Opening => AccountPhase::Opening,
        };
        AccountStatus {
            identity: Some(account.config.identity),
            phase,
            read: account.read.as_ref().map(|(read, _)| Arc::clone(read)),
            read_key: account.read.as_ref().map(|(_, key)| Arc::clone(key)),
            problems: account.problems.iter().copied().collect(),
            last_read_ms: account.last_read_ms,
            moved: account.moving.ready().cloned(),
            new_recovery_code: self.new_recovery_code_asks(),
            yet_to_follow: self.yet_to_follow(),
            no_longer_served_by: account.no_longer_served_by(self.config.tunables.not_served_after),
            friendships: self.friendship_statuses(),
        }
    }

    // ---- operations ------------------------------------------------------

    fn start_bind(&mut self) {
        self.node_generation += 1;
        let generation = self.node_generation;
        let (wanted, mut unwanted) = oneshot::channel();
        self.node = Node::Binding { _wanted: wanted };
        let (sink, source) = EventSink::new();
        self.pending_source = Some((generation, source));
        let identity = Arc::clone(&self.host.identity);
        let binder = Arc::clone(&self.binder);
        let gate = self.gate.clone();
        let tunables = self.config.tunables.clone();
        let me = self.me.clone();
        let stores = Arc::clone(&self.stores);
        tokio::spawn(async move {
            // The node before this one may still have the stores open, and
            // so may a bind that is no longer wanted.
            let turn = tokio::select! {
                biased;
                _ = &mut unwanted => return,
                turn = tokio::time::timeout(
                    tunables.node_handover_deadline,
                    stores.lock_owned(),
                ) => turn.ok(),
            };
            let result = bind(identity, binder, gate, tunables, sink, unwanted)
                .await
                .map(|(transport, device)| {
                    let bound_at = Instant::now();
                    let running = RunningNode {
                        transport,
                        turn,
                        bound_at,
                    };
                    (running, device)
                });
            // A node nobody is left to run is shut down here.
            if let Err(Input::Bound {
                result: Ok((running, _)),
                ..
            }) = Self::deliver(&me, Input::Bound { generation, result })
            {
                running.shut_down().await;
            }
        });
    }

    fn bound_done(&mut self, generation: u64, result: Result<NewNode<B::Transport>, WaitReason>) {
        if generation != self.node_generation || !matches!(self.node, Node::Binding { .. }) {
            if let Ok((running, _)) = result {
                tokio::spawn(running.shut_down());
            }
            return;
        }
        let source = self
            .pending_source
            .take()
            .filter(|(g, _)| *g == generation)
            .map(|(_, s)| s);
        match result {
            Ok((running, device)) => {
                let node = running.transport.node_id();
                for waiter in self.node_waiters.drain(..) {
                    let _ = waiter.send(Ok(Arc::clone(&running.transport)));
                }
                // The bind may have read the keys before they were stored,
                // or before the account a waiter named.
                let waiters = std::mem::take(&mut self.keys_waiters);
                let read_again = device.is_none() || !waiters.is_empty();
                self.node = Node::Bound { running, device };
                self.node_attempt = 0;
                if read_again {
                    self.refresh_device_keys(waiters);
                } else {
                    answer_all(waiters);
                }
                self.new_source = source;
                self.line(
                    None,
                    ActivityKind::NodeBound,
                    Some(redact::id_prefix(&node.0)),
                    None,
                    None,
                );
            }
            Err(reason) => {
                let delay = backoff(&self.config.tunables, self.node_attempt, b"node");
                self.node_attempt = self.node_attempt.saturating_add(1);
                self.wait_to_bind(reason, delay);
            }
        }
    }

    /// Binds nothing until `delay` has passed, and tells whoever is waiting
    /// for a node so.
    fn wait_to_bind(&mut self, reason: WaitReason, delay: Duration) {
        self.node = Node::Waiting {
            reason,
            retry_at: Instant::now() + delay,
        };
        self.fail_requests(VerbError::NodeUnavailable(reason));
        for waiter in self.node_waiters.drain(..) {
            let _ = waiter.send(Err(VerbError::NodeUnavailable(reason)));
        }
        // The next bind reads them afresh.
        answer_all(std::mem::take(&mut self.keys_waiters));
        for slot in self.slots.values_mut() {
            for removal in slot.removals.drain(..) {
                let _ = removal.send(Ok(Removal::Pending));
            }
        }
    }

    /// The document a ticket for `vault` is given for: the one it syncs on,
    /// unless this device publishes nothing to it or a re-key moved the
    /// vault off it. A ticket makes another writer, which would publish
    /// there whatever this device holds back.
    fn shareable_doc(&self, vault: &VaultId) -> Result<DocId, VerbError> {
        let doc = self
            .wanted_doc(vault)
            .or_else(|| match self.slots.get(vault) {
                Some(Slot {
                    phase: SlotPhase::Running(doc),
                    ..
                }) => Some(*doc),
                _ => None,
            })
            .ok_or(VerbError::NoDoc)?;
        let read = self.account.as_ref().and_then(|a| a.read.as_ref());
        if read.is_some_and(|(read, _)| self.moved_elsewhere(read, vault, doc)) {
            return Err(VerbError::MovedOn);
        }
        match self.index_says(vault, doc) {
            IndexSays::Publish => Ok(doc),
            IndexSays::MovedOn => Err(VerbError::MovedOn),
            IndexSays::Unread => Err(VerbError::FleetUnread),
            IndexSays::NotIndexed => Err(VerbError::NotInFleet),
        }
    }

    /// Every document something here names: the list, the state file, the
    /// account or its index.
    fn named_docs(&self) -> BTreeSet<DocId> {
        self.desired
            .iter()
            .flatten()
            .filter_map(|(_, w)| w.doc)
            .chain(self.state.vaults.values().filter_map(|r| r.doc))
            .chain(self.state.tombstones.iter().map(|t| t.doc))
            .chain(self.fleet_doc())
            .chain(self.serving)
            .chain(self.friendship_docs())
            .chain(self.account.as_ref().and_then(|a| a.moving.doc()))
            .chain(self.indexed_docs())
            .collect()
    }

    fn run_request(&mut self, request: Request) {
        let Some((transport, _)) = self.bound() else {
            self.requests.push(request);
            return;
        };
        let me = self.me.clone();
        let timeout = self.config.tunables.transport_call_timeout;
        match request {
            Request::Create {
                vault,
                pairing,
                reply,
            } => Self::spawn_pairing(
                me,
                timeout,
                self.keyfile_keys(),
                async move { transport.create_doc().await },
                vault,
                Arrival::Created,
                pairing,
                self.node_generation,
                reply,
            ),
            Request::Join {
                vault,
                ticket,
                joined_for,
                pairing,
                reply,
            } => {
                let also = self.may_hold_doc(transport.write_ticket_document(ticket.as_bytes()));
                Self::spawn_pairing(
                    me,
                    timeout,
                    self.keyfile_keys(),
                    async move { transport.join_doc(ticket, also).await },
                    vault,
                    Arrival::Joined(joined_for),
                    pairing,
                    self.node_generation,
                    reply,
                );
            }
            Request::Share { vault, reply } => self.share(transport, vault, reply),
            Request::Orphans { reply } => {
                // A move's new document may not be named here yet: not while
                // one is under way, nor before a complete read says none is.
                if let Some(unsettled) = self.account_unsettled() {
                    let _ = reply.send(Err(unsettled));
                    return;
                }
                // Nor may one a friendship is being made on.
                if self.friendship_arriving() {
                    let _ = reply.send(Err(FriendshipRefused::InFlight.into()));
                    return;
                }
                let named = self.named_docs();
                tokio::spawn(async move {
                    let docs = answer(timeout, transport.list_docs()).await;
                    let _ = reply.send(
                        docs.map(|docs| docs.into_iter().filter(|d| !named.contains(d)).collect()),
                    );
                });
            }
            Request::CreateFleet { reply } => {
                tokio::spawn(async move {
                    let _ = reply.send(answer(timeout, transport.create_doc()).await);
                });
            }
            Request::JoinFleet { ticket, reply } => {
                tokio::spawn(async move {
                    let _ =
                        reply.send(answer(timeout, transport.join_doc(ticket, Vec::new())).await);
                });
            }
            Request::ShareFleet { reply } => {
                let Some(doc) = self.account_doc() else {
                    let _ = reply.send(Err(VerbError::NoAccount));
                    return;
                };
                if let Err(refused) = room_in(self.latest_read(), FleetView::room_for_device) {
                    let _ = reply.send(Err(refused));
                    return;
                }
                tokio::spawn(async move {
                    let _ = reply.send(answer(timeout, transport.share_ticket(doc)).await);
                });
            }
            Request::WriteFleet { record, reply } => self.write_fleet(transport, &record, reply),
            Request::WriteSwitch { switch, reply } => {
                self.write_switch(transport, switch, reply);
            }
            Request::Release {
                vault,
                asked,
                reply,
            } => self.release(transport, vault, asked, reply),
        }
    }

    /// Answers with a ticket for the vault's document, once the vault is
    /// known to open with a keyfile.
    fn share(&self, transport: Arc<B::Transport>, vault: VaultId, reply: Reply<String>) {
        let doc = match self.shareable_doc(&vault) {
            Ok(doc) => doc,
            Err(refused) => {
                let _ = reply.send(Err(refused));
                return;
            }
        };
        let keyfiles = self.keyfile_keys();
        let timeout = self.config.tunables.transport_call_timeout;
        tokio::spawn(async move {
            let ticket = match keyfiles.require_one(&vault).await {
                Ok(()) => answer(timeout, transport.share_ticket(doc)).await,
                Err(refused) => Err(refused),
            };
            let _ = reply.send(ticket);
        });
    }

    /// Whether an invite for `person` may be written: always for someone the
    /// latest read has, and for anyone new while the account has room.
    fn room_for(&self, person: &PersonId) -> Result<(), VerbError> {
        room_in(self.latest_read(), |view| {
            match view.people.person(person) {
                Some(_) => Ok(()),
                None => view.room_for_person(),
            }
        })
    }

    /// Seals and writes a record of this device's to the fleet document, at
    /// its next sequence there, recorded before the write starts.
    fn write_fleet(
        &mut self,
        transport: Arc<B::Transport>,
        record: &AccountRecord,
        reply: Reply<()>,
    ) {
        if let Some(refused) = self.fleet_write_refused() {
            let _ = reply.send(Err(refused));
            return;
        }
        if let AccountRecord::Holding(holding) = record
            && self.release_in_flight(&holding.vault_id)
        {
            let _ = reply.send(Err(VerbError::ReleaseInFlight));
            return;
        }
        if let AccountRecord::IssuedInvite(IssuedInvite { person_id, .. })
        | AccountRecord::ReceivedInvite(ReceivedInvite { person_id, .. }) = record
            && let Err(refused) = self.room_for(person_id)
        {
            let _ = reply.send(Err(refused));
            return;
        }
        if let AccountRecord::PersonPin(pin) = record {
            self.person_pinned(pin);
        }
        let write = match self.seal_fleet(record) {
            Ok(sealed) => sealed.put(transport),
            Err(e) => {
                let _ = reply.send(Err(e));
                return;
            }
        };
        tokio::spawn(async move {
            let _ = reply.send(write.await);
        });
    }

    /// Writes this device's released holding of `vault` to the fleet
    /// document and waits for another current device to hold it; see
    /// [`crate::SyncService::release_and_remove`].
    fn release(
        &mut self,
        transport: Arc<B::Transport>,
        vault: VaultId,
        asked: ReleaseAsked,
        reply: Reply<Removal>,
    ) {
        if let Some(refused) = self.fleet_write_refused() {
            let _ = reply.send(Err(refused));
            return;
        }
        self.drop_abandoned_releases();
        if self.releases.contains_key(&vault) {
            let _ = reply.send(Err(VerbError::ReleaseInFlight));
            return;
        }
        let vault_key = vault.clone();
        let write = match self.seal_release(&vault, asked) {
            Ok(write) => write,
            Err(e) => {
                let _ = reply.send(Err(e));
                return;
            }
        };
        let SealedRelease {
            doc,
            fleet_vault,
            peers,
            intent,
            release: write,
        } = write;
        let entry = write.entry();
        let me = self.me.clone();
        let retry = self.config.tunables.release_ask_retry;
        let mut task = JoinSet::new();
        task.spawn(async move {
            // The switch-off first, so no device reads the release without
            // the intent that says why.
            let result = match intent {
                Some(intent) => intent.put(Arc::clone(&transport)).await,
                None => Ok(()),
            };
            let result = match result {
                Ok(()) => write.put(Arc::clone(&transport)).await,
                Err(e) => Err(e),
            };
            let written = result.is_ok();
            Self::send(
                &me,
                Input::ReleaseWritten {
                    vault: vault.clone(),
                    entry,
                    result,
                },
            );
            if written {
                ask_holders(&transport, peers, entry, retry, |peer| {
                    let vault = vault.clone();
                    Self::send(&me, Input::ReleaseHeld { vault, entry, peer });
                })
                .await;
            }
        });
        self.releases.insert(
            vault_key,
            PendingRelease {
                doc,
                fleet_vault,
                entry,
                asked,
                phase: ReleasePhase::Writing,
                holders: BTreeSet::new(),
                reply,
                _task: task,
            },
        );
    }

    /// The released holding of `vault`'s current epoch, sealed: the epoch
    /// the account's latest complete fleet read signs on the vault's
    /// document, its sync switched on or off. The read must be from after
    /// this device's own latest fleet write. Asked here, this device's
    /// switch-off of itself is sealed before it; asked by another device's
    /// switch-off, the stricter guard must allow it first
    /// ([`FleetVault::switched_off_copies`]); asked here only if the copy is
    /// held elsewhere, so must [`FleetVault::last_copy`].
    fn seal_release(
        &mut self,
        vault: &VaultId,
        asked: ReleaseAsked,
    ) -> Result<SealedRelease, VerbError> {
        let (_, device) = self.enrolled().ok_or_else(|| self.not_enrolled())?;
        self.account.as_ref().ok_or(VerbError::NoAccount)?;
        let doc = self.vault_doc(vault).ok_or(VerbError::NoDoc)?;
        // One that may miss a write of this device's own could be from before
        // it indexed or re-keyed the vault, or switched itself back on.
        let read = self.read_to_move_from(RemovalSet::Nobody)?;
        let fleet_vault = self.wanted_fleet_vault(vault);
        let epoch = read
            .view
            .vaults
            .iter()
            .find(|v| v.doc_id == doc.0 && Some(v.vault_id) == fleet_vault)
            .ok_or_else(|| {
                // The account still indexes a vault it moved, so removing it
                // unheard isn't the answer.
                if self.moved_elsewhere(&read, vault, doc) {
                    VerbError::MovedOn
                } else {
                    VerbError::NotInFleet
                }
            })?;
        let peers: Vec<NodeId> = self.other_endpoints(&device).into_iter().collect();
        if peers.is_empty() {
            return Err(VerbError::NoOtherDevice);
        }
        // Refused now rather than once the release is heard, where it can
        // be: a release no removal follows leaves the fleet saying this
        // device let go.
        if !self.has_room_for(&Tombstone {
            vault: vault.clone(),
            doc,
        }) {
            return Err(VerbError::TooManyRemovals);
        }
        // Where the copy has to be held elsewhere, only a device that
        // vouches for it may hear the release: one that never had the vault,
        // or is switched off itself, can't stand in for it.
        let peers = match vouching_for(asked, epoch, &read, &device.device_id())? {
            None => peers,
            Some(vouching) => {
                let peers = self.endpoints_of(&vouching)?;
                if peers.is_empty() {
                    return Err(SwitchOffRefused::NotUpToDateElsewhere.into());
                }
                peers
            }
        };
        let fleet_vault = epoch.vault_id;
        let asked_here = match asked {
            ReleaseAsked::Here | ReleaseAsked::HereIfHeldElsewhere { .. } => true,
            ReleaseAsked::SwitchedOff { .. } => false,
        };
        let switch_off = asked_here.then(|| {
            AccountRecord::SwitchIntent(SwitchIntent {
                vault_id: fleet_vault,
                device_id: device.device_id(),
                on: false,
            })
        });
        let release = AccountRecord::Holding(Holding {
            vault_id: epoch.vault_id,
            epoch: epoch.epoch,
            doc_id: epoch.doc_id,
            has_secrets: false,
            own_head: None,
            peer_heads: Vec::new(),
            released: true,
        });
        // Sealed in the order they are to land.
        let intent = switch_off
            .map(|record| self.seal_fleet(&record))
            .transpose()?;
        Ok(SealedRelease {
            doc,
            fleet_vault,
            peers,
            intent,
            release: self.seal_fleet(&release)?,
        })
    }

    /// The endpoints of `devices` that the roster the latest fleet read
    /// gave names as current; [`VerbError::FleetUnread`] before it gave one.
    fn endpoints_of(&self, devices: &BTreeSet<FleetDeviceId>) -> Result<Vec<NodeId>, VerbError> {
        let roster = self.roster.as_deref().ok_or(VerbError::FleetUnread)?;
        Ok(roster
            .devices()
            .iter()
            .filter(|device| devices.contains(&device.device_id()))
            .map(|device| NodeId(device.endpoint_id()))
            .collect())
    }

    /// The endpoints of the account's current devices other than `me`, by
    /// the roster the latest fleet read gave.
    fn other_endpoints(&self, me: &DeviceSyncKeys) -> BTreeSet<NodeId> {
        let me = me.device_id();
        self.roster
            .as_deref()
            .map(|roster| {
                roster
                    .devices()
                    .iter()
                    .filter(|device| device.device_id() != me)
                    .map(|device| NodeId(device.endpoint_id()))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn release_written(
        &mut self,
        vault: &VaultId,
        entry: ContentHash,
        result: Result<(), VerbError>,
    ) {
        let Some(pending) = self.releases.get_mut(vault).filter(|p| p.entry == entry) else {
            return;
        };
        if let Err(e) = result {
            if let Some(pending) = self.releases.remove(vault) {
                let _ = pending.reply.send(Err(e));
            }
            return;
        }
        pending.phase = ReleasePhase::Asking {
            deadline: Instant::now() + self.config.tunables.release_seen_deadline,
        };
    }

    /// `peer` says its store holds the release `entry` of `vault` whole.
    fn release_held(&mut self, vault: &VaultId, entry: ContentHash, peer: NodeId) {
        let Some(pending) = self
            .releases
            .get_mut(vault)
            .filter(|p| p.entry == entry && matches!(p.phase, ReleasePhase::Asking { .. }))
        else {
            return;
        };
        pending.holders.insert(peer);
        self.hear_releases();
    }

    /// Each release a current device other than this one says it holds
    /// has been heard, and is owed a read of the fleet document. Checked as
    /// answers come and on every pass, so an answer from a device the
    /// roster names only after a later read counts once it does.
    fn hear_releases(&mut self) {
        let Some((_, device)) = self.enrolled() else {
            return;
        };
        let current = self.other_endpoints(&device);
        let Some(account) = self.account.as_mut() else {
            return;
        };
        for pending in self.releases.values_mut() {
            if let ReleasePhase::Asking { deadline } = pending.phase
                && pending
                    .holders
                    .iter()
                    .any(|holder| current.contains(holder))
            {
                pending.phase = ReleasePhase::Heard {
                    deadline,
                    last_read: account.generation,
                };
                account.dirty = true;
            }
        }
    }

    /// The read `generation` is in: finishes each release heard before it
    /// began, if it missed nothing. One that did leaves them to the next.
    fn finish_releases(&mut self, generation: u64) {
        if self.complete_read().is_none() {
            return;
        }
        let read: Vec<VaultId> = self
            .releases
            .iter()
            .filter(|(_, p)| matches!(p.phase, ReleasePhase::Heard { last_read, .. } if last_read < generation))
            .map(|(vault, _)| vault.clone())
            .collect();
        for vault in read {
            self.finish_release(&vault);
        }
    }

    /// The release of `vault` was heard, and the fleet read since: remove
    /// the vault, unless it has
    /// moved to another document since (switching its sync off isn't a
    /// move) or that read no longer allows it.
    fn finish_release(&mut self, vault: &VaultId) {
        let Some(pending) = self.releases.remove(vault) else {
            return;
        };
        // A caller that stopped waiting isn't told the vault went, so it
        // doesn't go: the client still syncs it, with the release standing
        // until the client writes a fresh holding.
        if pending.reply.is_closed() {
            return;
        }
        if self.vault_doc(vault) != Some(pending.doc) {
            let _ = pending.reply.send(Err(VerbError::Superseded));
        } else if !self.still_heard(&pending) {
            let _ = pending.reply.send(Err(VerbError::ReleaseUnseen));
        } else {
            self.remove(vault, pending.reply);
        }
    }

    /// Whether a device that said it holds the release still counts by the
    /// latest read: one that is still current, and, where the copy has to be
    /// held elsewhere, still vouches for it, as it may have let its own go
    /// since. At another device's word, the vault must still be switched off
    /// here by another device too.
    fn still_heard(&self, pending: &PendingRelease) -> bool {
        let (Some((_, device)), Some(read)) = (self.enrolled(), self.complete_read()) else {
            return false;
        };
        let count: BTreeSet<NodeId> = if pending.asked == ReleaseAsked::Here {
            self.other_endpoints(&device)
        } else {
            read.view
                .vaults
                .iter()
                .find(|v| v.vault_id == pending.fleet_vault && v.doc_id == pending.doc.0)
                .and_then(|epoch| {
                    vouching_for(pending.asked, epoch, read, &device.device_id()).ok()
                })
                .flatten()
                .and_then(|vouching| self.endpoints_of(&vouching).ok())
                .into_iter()
                .flatten()
                .collect()
        };
        !pending.holders.is_disjoint(&count)
    }

    /// Forgets each release whose caller stopped waiting: it removes
    /// nothing now, and holds no place against a fresh holding or release.
    fn drop_abandoned_releases(&mut self) {
        self.releases
            .retain(|_, pending| !pending.reply.is_closed());
    }

    /// Whether this device is letting the vault `fleet_vault` go: a holding
    /// of it written now would stand over the released one.
    fn release_in_flight(&mut self, fleet_vault: &FleetVaultId) -> bool {
        self.drop_abandoned_releases();
        self.releases
            .values()
            .any(|pending| &pending.fleet_vault == fleet_vault)
    }

    /// Releases no other device held in time give up; nothing is
    /// removed.
    fn expire_releases(&mut self, now: Instant) {
        let expired: Vec<VaultId> = self
            .releases
            .iter()
            .filter(|(_, p)| p.phase.deadline().is_some_and(|deadline| deadline <= now))
            .map(|(vault, _)| vault.clone())
            .collect();
        for vault in expired {
            if let Some(pending) = self.releases.remove(&vault) {
                let _ = pending.reply.send(Err(VerbError::ReleaseUnseen));
            }
        }
    }

    /// Seals `record` as this device's at its next sequence in the fleet
    /// document, and records that sequence. The sequence is on disk before
    /// the write starts, so no two records of this device's ever share one.
    fn seal_fleet(&mut self, record: &AccountRecord) -> Result<SealedFleetWrite, VerbError> {
        let config = self
            .account
            .as_ref()
            .map(|a| a.config.clone())
            .ok_or(VerbError::NoAccount)?;
        let (_, device) = self.enrolled().ok_or_else(|| self.not_enrolled())?;
        let now_micros = self.config.clock.now_micros();
        let fleet_record = self
            .state
            .fleet
            .as_mut()
            .filter(|f| f.doc == config.doc)
            .ok_or(VerbError::NoAccount)?;
        let sequence = fleet::next(fleet_record.last_sequence, now_micros)
            .ok_or(VerbError::SequenceExhausted)?;
        fleet_record.last_sequence = Some(sequence);
        let durable = Box::pin(self.made_durable());
        let sealed = fleet::seal(&config, &device, sequence, record).map_err(VerbError::from)?;
        if let Some(account) = self.account.as_mut() {
            account.own_writes = OwnWrites::Unread;
        }
        let (done, next) = oneshot::channel();
        Ok(SealedFleetWrite {
            doc: config.doc,
            sealed,
            durable,
            timeout: self.config.tunables.transport_call_timeout,
            after: self.last_fleet_write.replace(next),
            _done: done,
            _in_flight: Arc::clone(&self.fleet_writes),
        })
    }

    /// Writes the state as it is now; resolves to whether it reached the
    /// disk.
    fn made_durable(&mut self) -> impl Future<Output = bool> + Send + 'static {
        let snapshot = self.snapshot();
        let persister = self.persister.clone();
        let dir = self.config.state_dir.clone();
        async move {
            tokio::task::spawn_blocking(move || persister.flush(&dir))
                .await
                .is_ok_and(|f| f.ok && f.sequence >= snapshot)
        }
    }

    /// Runs a create or join, reporting the document it returns.
    #[allow(clippy::too_many_arguments)]
    fn spawn_pairing(
        me: mpsc::WeakUnboundedSender<Input<B::Transport>>,
        timeout: std::time::Duration,
        keyfiles: KeyfileKeys,
        call: impl Future<Output = Result<DocId, TransportError>> + Send + 'static,
        vault: VaultId,
        arrival: Arrival,
        pairing: u64,
        node_generation: u64,
        reply: Reply<DocId>,
    ) {
        tokio::spawn(async move {
            let result = match keyfiles.refuse_without_one(&vault).await {
                Ok(()) => tokio::time::timeout(timeout, call)
                    .await
                    .unwrap_or(Err(TransportError::Failed))
                    .map_err(VerbError::Transport),
                Err(refused) => Err(refused),
            };
            Self::send(
                &me,
                Input::Paired {
                    vault,
                    result,
                    arrival,
                    pairing,
                    node_generation,
                    reply,
                },
            );
        });
    }

    /// Whether `doc` is the account's own: its fleet document, or a
    /// friendship's.
    fn is_the_accounts(&self, doc: DocId) -> bool {
        self.fleet_doc() == Some(doc) || self.is_a_friendships(doc)
    }

    fn paired(
        &mut self,
        vault: &VaultId,
        result: Result<DocId, VerbError>,
        arrival: Arrival,
        pairing: u64,
        node_generation: u64,
        reply: Reply<DocId>,
    ) {
        let created = arrival == Arrival::Created;
        let current = self.pairings.get(vault) == Some(&pairing);
        self.end_pairing(vault, pairing);
        let doc = match result {
            Ok(doc) => doc,
            Err(error) => {
                let _ = reply.send(Err(error));
                return;
            }
        };
        let holder = self.holder_of(doc);
        // The account's documents are never a vault's, and never let go of
        // here.
        let held_elsewhere =
            holder.as_ref().is_some_and(|holder| holder != vault) || self.is_the_accounts(doc);
        // A document the vault already holds is its own, running or about
        // to: never let go of here.
        let held_here = holder.as_ref() == Some(vault)
            || self.slots.get(vault).is_some_and(
                |s| matches!(s.phase, SlotPhase::Starting(d) | SlotPhase::Running(d) if d == doc),
            );
        let refusal = if held_elsewhere || self.state.tombstones.iter().any(|t| &t.vault == vault) {
            Some(VerbError::DocInUse)
        } else if !current || reply.is_closed() {
            // Removed meanwhile, or no one is waiting to record what it
            // returns.
            Some(VerbError::Superseded)
        } else if !self.desired.as_ref().is_some_and(|d| d.contains_key(vault))
            && self.desired.as_ref().is_some_and(|d| d.len() >= MAX_VAULTS)
        {
            Some(VerbError::TooManyVaults)
        } else {
            None
        };
        let record = match refusal {
            None => self.record_mut(vault),
            Some(_) => None,
        };
        let Some(record) = record else {
            // Not left open with nothing running it: a document just made
            // goes, one joined is left. One a vault already holds (this one
            // or another) is that vault's, and stays as it is.
            if !held_elsewhere
                && !held_here
                && let Some((transport, _)) = self.bound()
            {
                let timeout = self.config.tunables.transport_call_timeout;
                tokio::spawn(async move {
                    let _ = if created {
                        tokio::time::timeout(timeout, transport.drop_doc(doc)).await
                    } else {
                        tokio::time::timeout(timeout, transport.leave_doc(doc)).await
                    };
                });
            }
            let _ = reply.send(Err(refusal.unwrap_or(VerbError::TooManyVaults)));
            return;
        };
        let moved = record.doc != Some(doc);
        record.set_doc(Some(doc));
        match arrival {
            Arrival::Created => record.proof = Proof::Proved,
            // Such a document waits for a peer's copy even where it has
            // standing, unless it proved itself already.
            Arrival::Joined(JoinedFor::Unshown) if record.proof == Proof::Unproved => {
                record.proof = Proof::AwaitingCopy;
            }
            Arrival::Joined(_) => {}
        }
        self.state_changed();
        // The vault keeps the id the list names it by: what uses the id
        // checks it against the document.
        let fleet_vault = self.wanted_fleet_vault(vault);
        self.desired.get_or_insert_with(BTreeMap::new).insert(
            vault.clone(),
            Wanted {
                doc: Some(doc),
                enabled: true,
                fleet_vault,
            },
        );
        let open = match self.slots.get(vault).map(|s| s.phase) {
            Some(SlotPhase::Starting(old) | SlotPhase::Running(old)) if old != doc => Some(old),
            _ => None,
        };
        if let (Some(old), Some((transport, _))) = (open, self.bound()) {
            let timeout = self.config.tunables.transport_call_timeout;
            tokio::spawn(async move {
                let _ = tokio::time::timeout(timeout, transport.leave_doc(old)).await;
            });
        }
        let generation = self.next_generation();
        let same_node = node_generation == self.node_generation;
        self.slot(vault)
            .run_paired(doc, generation, moved, same_node);
        let kind = if created {
            ActivityKind::Created
        } else {
            ActivityKind::Joined
        };
        self.line(Some(vault), kind, None, None, None);
        // Answered once the record is on disk, so a client killed before
        // it recorded what this returns finds it in [`Self::doc_of`] after
        // a relaunch. The pairing took effect whether or not the write
        // succeeds: a failed one is reported, and tried again, as any is.
        self.snapshot();
        let persister = self.persister.clone();
        let dir = self.config.state_dir.clone();
        let me = self.me.clone();
        drop(tokio::task::spawn_blocking(move || {
            Self::send(&me, Input::Persisted(persister.flush(&dir)));
            let _ = reply.send(Ok(doc));
        }));
    }

    /// The document this device's record keeps `vault` on; none for a vault
    /// it's letting go of, whose record stays only until the document goes.
    fn doc_of(&self, vault: &VaultId) -> Option<DocId> {
        if self.state.tombstones.iter().any(|t| &t.vault == vault) {
            return None;
        }
        self.state.vaults.get(vault).and_then(|record| record.doc)
    }

    /// Takes a first copy of `vault` from the copies its latest round found
    /// due ([`crate::first_copy`]), off the actor.
    fn first_copy(&mut self, vault: VaultId, opener: Arc<dyn CopyOpener>, reply: Reply<FirstCopy>) {
        if self.engines.contains_key(&vault) {
            let _ = reply.send(Err(FirstCopyRefused::HasCopy.into()));
            return;
        }
        if let Some(reason) = self.node_unavailable() {
            let _ = reply.send(Err(VerbError::NodeUnavailable(reason)));
            return;
        }
        let Some((doc, due, in_flight)) =
            self.slots.get(&vault).and_then(|slot| match slot.phase {
                SlotPhase::Running(doc) => {
                    // Only copies from devices still read, as whose they
                    // were: one removed since the round can't be merged
                    // from, and another account's isn't an own one's.
                    let readers = self.readers(&vault);
                    let due: Vec<_> = (slot.memo.due.iter())
                        .filter(|d| {
                            readers.as_ref().is_some_and(|readers| {
                                readers.binds(&d.author.0, &d.device.into())
                                    && d.source.answers_for(&d.device, readers)
                            })
                        })
                        .cloned()
                        .collect();
                    Some((doc, due, &slot.first_copy))
                }
                _ => None,
            })
        else {
            let _ = reply.send(Err(VerbError::NotRunning));
            return;
        };
        let Some(claimed) = in_flight.claim() else {
            let _ = reply.send(Err(FirstCopyRefused::InFlight.into()));
            return;
        };
        let Some((transport, _)) = self.bound() else {
            let _ = reply.send(Err(VerbError::NotRunning));
            return;
        };
        let taking = first_copy::Taking {
            vault,
            doc,
            transport,
            keys: Arc::clone(&self.host.keys),
            gate: self.gate.clone(),
            tunables: self.config.tunables.clone(),
            due,
            opener,
            claimed,
        };
        tokio::spawn(async move {
            let _ = reply.send(first_copy::take(taking).await);
        });
    }

    fn start_open(&mut self, vault: &VaultId, doc: DocId) {
        let Some((transport, _)) = self.bound() else {
            return;
        };
        let generation = self.next_generation();
        let slot = self.slot(vault);
        slot.generation = generation;
        slot.phase = SlotPhase::Starting(doc);
        slot.busy = true;
        let me = self.me.clone();
        let timeout = self.config.tunables.transport_call_timeout;
        let vault = vault.clone();
        tokio::spawn(async move {
            let opened = tokio::time::timeout(timeout, transport.open_doc(doc))
                .await
                .unwrap_or(Err(TransportError::Failed));
            Self::send(
                &me,
                Input::Done {
                    vault,
                    generation,
                    op: Op::Opened(doc, opened),
                },
            );
        });
    }

    fn start_leave(&mut self, vault: &VaultId, doc: DocId) {
        let Some((transport, _)) = self.bound() else {
            self.slot(vault).phase = SlotPhase::Off;
            return;
        };
        let generation = self.next_generation();
        let slot = self.slot(vault);
        slot.generation = generation;
        slot.phase = SlotPhase::Leaving(doc);
        slot.busy = true;
        slot.merging = false;
        let me = self.me.clone();
        let timeout = self.config.tunables.transport_call_timeout;
        let vault = vault.clone();
        tokio::spawn(async move {
            let _ = tokio::time::timeout(timeout, transport.leave_doc(doc)).await;
            Self::send(
                &me,
                Input::Done {
                    vault,
                    generation,
                    op: Op::Left,
                },
            );
        });
    }

    fn start_drop(&mut self, vault: &VaultId, doc: DocId) {
        let Some((transport, _)) = self.bound() else {
            return;
        };
        let generation = self.next_generation();
        let slot = self.slot(vault);
        slot.generation = generation;
        slot.busy = true;
        // The tombstone is on disk before the drop starts.
        let sequence = self.snapshot();
        let persister = self.persister.clone();
        let dir = self.config.state_dir.clone();
        let temp = self.config.temp_dir.clone();
        let me = self.me.clone();
        let timeout = self.config.tunables.transport_call_timeout;
        let vault = vault.clone();
        tokio::spawn(async move {
            let durable = tokio::task::spawn_blocking(move || persister.flush(&dir))
                .await
                .is_ok_and(|f| f.ok && f.sequence >= sequence);
            let result = if durable {
                match tokio::time::timeout(timeout, transport.drop_doc(doc)).await {
                    Ok(Ok(()) | Err(TransportError::DocMissing)) => {
                        let swept = vault.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            round::sweep_temp(&temp, Some(&swept));
                        })
                        .await;
                        Ok(())
                    }
                    Ok(Err(e)) => Err(VerbError::Transport(e)),
                    Err(_) => Err(VerbError::Transport(TransportError::Failed)),
                }
            } else {
                Err(VerbError::StateUnwritable)
            };
            Self::send(
                &me,
                Input::Done {
                    vault,
                    generation,
                    op: Op::Dropped(result),
                },
            );
        });
    }

    fn start_round(&mut self, vault: &VaultId, doc: DocId) {
        let Some((transport, device)) = self.enrolled() else {
            return;
        };
        // The account may have been read since.
        self.record_saved_merges(vault);
        self.settle_replaced(vault, doc);
        let mut record = self.state.vaults.get(vault).cloned().unwrap_or_default();
        let merge_again = self.slot(vault).merge_again(doc, &mut record);
        let standing = self.has_standing(vault, doc);
        let index = self.index_says(vault, doc);
        let epoch = self.committed_epoch(vault, doc, index);
        let password_holds = (epoch.as_ref()).and_then(|_| self.password_holds(vault, doc));
        let attached = self.engines.get(vault);
        let engine = attached.map(|a| Arc::clone(&a.engine));
        let attachment = attached.map(|a| a.attachment);
        let latest_vouch = attached.map_or_else(Arc::default, |a| Arc::clone(&a.latest_vouch));
        let me = self.me.clone();
        let generation = self.next_generation();
        let slot = self.slot(vault);
        slot.generation = generation;
        slot.busy = true;
        slot.dirty = false;
        slot.resets_at_start = slot.resets;
        if let Some(attachment) = attachment
            && slot.engine.is_none()
        {
            // The vault was removed and paired again under one engine, whose
            // first report was heard before.
            slot.engine = Some(AttachedMirror {
                attachment,
                saved: None,
                reported: true,
            });
        }
        let hold_publish = slot.hold.is_some();
        let decisions = std::mem::take(&mut slot.decisions);
        for (node, peer) in &mut slot.peers {
            if std::mem::take(&mut peer.came_back) {
                slot.memo.came_back(*node);
            }
        }
        // A copy: a round whose report goes stale leaves the budgets as they
        // were.
        let memo = slot.memo.clone();
        let merging_vault = vault.clone();
        let merging_me = me.clone();
        let input = RoundInput {
            vault: vault.clone(),
            doc,
            transport,
            device,
            readers: self.readers(vault),
            engine,
            record,
            merge_again,
            handed_over: self.slot(vault).handed_over_on.contains(&doc),
            standing,
            holds: index.holds(),
            password_holds,
            epoch,
            memo,
            hold_publish,
            attachment,
            latest_vouch,
            host: self.host.clone(),
            tunables: self.config.tunables.clone(),
            clock: Arc::clone(&self.config.clock),
            gate: self.gate.clone(),
            temp_dir: self.config.temp_dir.clone(),
            merging: Box::new(move || {
                Self::send(
                    &merging_me,
                    Input::Merging {
                        vault: merging_vault.clone(),
                        generation,
                    },
                );
            }),
            decisions,
        };
        let vault = vault.clone();
        tokio::spawn(async move {
            let report = round::run(input).await;
            Self::send(
                &me,
                Input::Done {
                    vault,
                    generation,
                    op: Op::Round(doc, Box::new(report)),
                },
            );
        });
    }

    fn done(&mut self, vault: &VaultId, generation: u64, mut op: Op) {
        if let Op::Round(_, report) = &mut op {
            // Sent once what the round did is applied and published.
            self.answers.append(&mut report.answers);
        }
        let Some(slot) = self.slots.get_mut(vault) else {
            return;
        };
        if let Op::Round(_, report) = &mut op
            && slot
                .void_through
                .is_some_and(|through| generation <= through)
        {
            report.merges.clear();
            slot.dirty = true;
        }
        if slot.generation != generation {
            // What a stale round did to the document is still done.
            if let Op::Round(doc, report) = op {
                self.keep_round_effects(vault, doc, &report);
            }
            return;
        }
        slot.busy = false;
        match op {
            Op::Opened(doc, result) => self.opened(vault, doc, result),
            Op::Left => {
                slot.phase = SlotPhase::Off;
                slot.peers.clear();
                self.line(Some(vault), ActivityKind::Left, None, None, None);
            }
            Op::Dropped(result) => self.dropped(vault, result),
            Op::Round(doc, report) => self.round_done(vault, doc, *report),
            Op::RetryDue => {}
        }
    }

    fn opened(&mut self, vault: &VaultId, doc: DocId, result: Result<(), TransportError>) {
        let tunables = self.config.tunables.clone();
        let slot = self.slot(vault);
        let failed = |slot: &mut Slot, reason| {
            let delay = backoff(&tunables, slot.open_attempt, vault.as_str().as_bytes());
            slot.open_attempt = slot.open_attempt.saturating_add(1);
            slot.phase = SlotPhase::Waiting {
                doc,
                reason,
                retry_at: Instant::now() + delay,
            };
        };
        match result {
            Ok(()) => {
                slot.phase = SlotPhase::Running(doc);
                slot.open_attempt = 0;
                slot.dirty = true;
                self.line(Some(vault), ActivityKind::Opened, None, None, None);
            }
            Err(TransportError::DocMissing) => {
                slot.phase = SlotPhase::NeedsPairing(doc);
                self.line(Some(vault), ActivityKind::DocMissing, None, None, None);
            }
            Err(TransportError::NodeLost) => self.node_lost(),
            Err(TransportError::Offline) => failed(slot, WaitReason::Offline),
            Err(_) => failed(slot, WaitReason::OpenFailed),
        }
    }

    /// Removes `vault`'s slot, answering the KDF decisions still queued on
    /// it: the vault isn't running any more.
    fn remove_slot(&mut self, vault: &VaultId) -> Option<Slot> {
        let mut slot = self.slots.remove(vault)?;
        for decision in slot.decisions.drain(..) {
            decision.verdict.fail(VerbError::NotRunning);
        }
        Some(slot)
    }

    fn dropped(&mut self, vault: &VaultId, result: Result<(), VerbError>) {
        match result {
            Ok(()) => {
                let replies = self
                    .remove_slot(vault)
                    .map(|s| s.removals)
                    .unwrap_or_default();
                self.state.vaults.remove(vault);
                self.others.remove(vault);
                self.state.tombstones.retain(|t| &t.vault != vault);
                self.state_changed();
                self.board.clear_vault(vault);
                self.line(Some(vault), ActivityKind::Dropped, None, None, None);
                for reply in replies {
                    let _ = reply.send(Ok(Removal::Done));
                }
            }
            Err(error) => {
                let delay = backoff(&self.config.tunables, 0, vault.as_str().as_bytes());
                let lost = error == VerbError::Transport(TransportError::NodeLost);
                let slot = self.slot(vault);
                for reply in slot.removals.drain(..) {
                    let _ = reply.send(if error == VerbError::StateUnwritable {
                        Err(error)
                    } else {
                        Ok(Removal::Pending)
                    });
                }
                if lost {
                    self.node_lost();
                } else {
                    // Retried by the reconcile after a pause, so a failing
                    // drop doesn't spin.
                    let slot = self.slot(vault);
                    slot.busy = true;
                    let generation = slot.generation;
                    let me = self.me.clone();
                    let vault = vault.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(delay).await;
                        Self::send(
                            &me,
                            Input::Done {
                                vault,
                                generation,
                                op: Op::RetryDue,
                            },
                        );
                    });
                }
            }
        }
    }

    /// Whose copies of `vault` are read, once the account's own devices are
    /// known.
    fn readers(&self, vault: &VaultId) -> Option<VaultReaders> {
        let own = self.roster.clone()?;
        let others = self.others.get(vault).cloned().unwrap_or_default();
        Some(VaultReaders::new(own, others))
    }

    /// The engine of `attachment` vouched for a file that holds `held` of its
    /// mirror: records the waiting merges it holds. Called before `file` is
    /// recorded as the vault's.
    fn mirror_held(
        &mut self,
        vault: &VaultId,
        attachment: u64,
        file: ContentHash,
        held: MirrorHeld,
    ) {
        let replaced = matches!(held, MirrorHeld::Replaced);
        // The file recorded holds what was merged, and so does one reported
        // since by an engine whose mirror holds it.
        let another_file = self.state.vaults.get(vault).is_some_and(|record| {
            (record.vouched).map_or(!record.accepted.is_empty(), |last| last.hash != file)
        });
        let Some(slot) = self.slots.get_mut(vault) else {
            return;
        };
        let Some(mirror) = slot.engine.as_mut() else {
            return;
        };
        let current = mirror.attachment == attachment;
        // Of an attach's first file, and of one an earlier attach reports,
        // all that is known is what it says.
        let unproved = !current || !std::mem::replace(&mut mirror.reported, true);
        match held {
            // An earlier engine's save says nothing of what this one merged.
            MirrorHeld::UpTo(point) if current => mirror.saved = mirror.saved.max(Some(point)),
            // A short file is [`Self::file_short`]'s.
            MirrorHeld::UpTo(_) | MirrorHeld::Short => {}
            MirrorHeld::Replaced => {
                mirror.saved = None;
                slot.waiting.clear();
                slot.void_through = Some(slot.generation);
                // The conflicts it held for the user went too.
                slot.memo.unlocked();
                slot.resets.unlocks += 1;
                slot.dirty = true;
            }
        }
        if another_file && (unproved || replaced) {
            self.forget_merged(vault);
        }
        self.record_saved_merges(vault);
    }

    /// An engine met a vault file that lacks something its mirror holds. The
    /// mirror still has every merge, but none counts as held until a file is
    /// vouched for again. True of the file whichever engine says so.
    fn file_short(&mut self, vault: &VaultId) {
        let Some(slot) = self.slots.get_mut(vault) else {
            return;
        };
        if let Some(mirror) = slot.engine.as_mut() {
            mirror.saved = None;
        }
        // A round under way may bring merges the file held when they ran.
        slot.void_through = Some(slot.generation);
        self.forget_merged(vault);
    }

    /// The vault's file may no longer hold what was merged into it: claims
    /// none of it, and has each device's present copy merged again. Into a
    /// mirror that has it, that changes nothing.
    fn forget_merged(&mut self, vault: &VaultId) {
        if let Some(record) = self.state.vaults.get_mut(vault)
            && record.doc.is_some()
        {
            record.file_replaced = true;
            self.state_changed();
        }
        let slot = self.slot(vault);
        slot.merged_copies.clear();
        slot.forgets += 1;
        slot.claims_dropped = false;
        slot.dirty = true;
    }

    /// The account no longer reads any claim of this device's from before
    /// each vault's merges were forgotten, unless they were again since.
    fn claims_dropped(&mut self, vaults: Vec<(VaultId, u64)>) {
        for (vault, forgets) in vaults {
            if let Some(slot) = self.slots.get_mut(&vault)
                && slot.forgets == forgets
            {
                slot.claims_dropped = true;
                slot.dirty = true;
            }
        }
    }

    /// Forgets that the vault's file was replaced, once every copy merged
    /// into the one before is in it again and the account reads no claim
    /// from before.
    fn settle_replaced(&mut self, vault: &VaultId, doc: DocId) {
        let readers = self.readers(vault);
        let claimed = self.may_still_claim(doc);
        let Some(slot) = self.slots.get(vault) else {
            return;
        };
        let Some(record) = self.state.vaults.get_mut(vault) else {
            return;
        };
        let merged_again = record.accepted.keys().all(|device| {
            slot.merged_copies.contains_key(device)
                || (readers.as_ref()).is_some_and(|readers| !readers.names(&device.into()))
        });
        if record.file_replaced && merged_again && (slot.claims_dropped || !claimed) {
            record.file_replaced = false;
            // A device no longer named had none merged again: named again, it
            // has, before anything is claimed of it.
            (record.accepted).retain(|device, _| slot.merged_copies.contains_key(device));
            self.state_changed();
        }
    }

    /// Whether the account may read a claim of this device's to hold copies
    /// from `doc`: it may until a read that missed nothing shows none.
    fn may_still_claim(&self, doc: DocId) -> bool {
        let (Some(read), Some((_, device))) = (self.complete_read(), self.enrolled()) else {
            return true;
        };
        let me = device.device_id();
        let vaults = read.view.vaults.iter().filter(|v| v.doc_id == doc.0);
        vaults
            .flat_map(|vault| &vault.holdings)
            .any(|(holder, holding)| *holder == me && !holding.peer_heads.is_empty())
    }

    /// How often `vault`'s merges have been forgotten since this device
    /// started.
    fn forgets(&self, vault: &VaultId) -> u64 {
        self.slots.get(vault).map_or(0, |slot| slot.forgets)
    }

    /// Whether `vault`'s record awaits a copy while the account's index says
    /// `index` of its document. The wait may then be for the document the
    /// vault moves to, written down before it is joined.
    fn synced_record_waits(&self, vault: &VaultId, index: IndexSays) -> bool {
        self.state.vaults.get(vault).is_some_and(|record| {
            record.proof == Proof::AwaitingCopy
                && record
                    .doc
                    .is_some_and(|doc| self.index_says(vault, doc) == index)
        })
    }

    /// Records each waiting merge the vault file has come to hold.
    fn record_saved_merges(&mut self, vault: &VaultId) {
        let slot = self.slot(vault);
        let saved = slot.engine.and_then(|mirror| mirror.saved);
        let (held, waiting) = std::mem::take(&mut slot.waiting)
            .into_iter()
            .partition(|waiting: &Waiting| waiting.at <= saved);
        slot.waiting = waiting;
        let held: Vec<Waiting> = held;
        for merge in held {
            self.record_merge(vault, merge);
        }
    }

    /// Records what a merge shows now that the vault file holds it: the
    /// document its copy came from holds the vault, and the copy, if it was
    /// settled, is this device's too.
    fn record_merge(&mut self, vault: &VaultId, merged: Waiting) {
        let Waiting { doc, merge, .. } = merged;
        let readers = self.readers(vault);
        let handed_over = self.slot(vault).handed_over_on.contains(&doc);
        let Some(record) = self
            .state
            .vaults
            .get_mut(vault)
            .filter(|record| record.doc == Some(doc))
        else {
            return;
        };
        let mut changed = false;
        let ends_wait = !handed_over || record.proof != Proof::AwaitingCopy;
        if record.proof != Proof::Proved && ends_wait {
            record.proof = Proof::Proved;
            changed = true;
        }
        if let Some((sequence, copy)) = merge.settled {
            if make_room(&mut record.accepted, &merge.device, readers.as_ref()) {
                let last = record.accepted.entry(merge.device).or_insert(0);
                changed |= sequence > *last;
                *last = (*last).max(sequence);
            }
            let slot = self.slot(vault);
            if let Some(readers) = &readers {
                slot.merged_copies
                    .retain(|device, _| readers.names(&device.into()));
            }
            // One that waited can be recorded after a later one that didn't.
            let held = slot.merged_copies.entry(merge.device);
            let held = held.or_insert((sequence, copy));
            if sequence > held.0 {
                *held = (sequence, copy);
            }
        }
        if changed {
            self.state_changed();
        }
    }

    /// Names the copies merged before this device started, which the state
    /// file keeps only by their sequence. One is recorded there once the
    /// vault file holds it, so it still does unless the file has been
    /// replaced since. That is known once the engine has reported the file it
    /// opened.
    fn keep_present(
        &mut self,
        vault: &VaultId,
        doc: DocId,
        present: &[(DeviceId, u64, ContentHash)],
    ) {
        let (Some(slot), Some(record)) = (self.slots.get_mut(vault), self.state.vaults.get(vault))
        else {
            return;
        };
        let reported = slot.engine.is_some_and(|mirror| mirror.reported);
        if !reported || record.file_replaced || record.doc != Some(doc) {
            return;
        }
        for (device, sequence, copy) in present {
            // One whose merge still waits for its save isn't in the record.
            if record.accepted.get(device) == Some(sequence) {
                slot.merged_copies
                    .entry(*device)
                    .or_insert((*sequence, *copy));
            }
        }
    }

    /// Records what a round did to the document and to this device's
    /// standing in it: copies merged, the proof, the head it wrote.
    fn keep_round_effects(&mut self, vault: &VaultId, doc: DocId, report: &RoundReport) {
        // Those made in a mirror since replaced by another engine's are that
        // engine's to make again: its file may not hold them.
        let attached = self.slot(vault).engine.map(|mirror| mirror.attachment);
        let merges = report
            .merges
            .iter()
            .filter(|_| attached == report.attachment);
        for &merge in merges {
            let slot = self.slot(vault);
            slot.waiting.push(Waiting {
                doc,
                at: merge.owed,
                merge,
            });
        }
        // Its save may have been reported before the round was.
        self.record_saved_merges(vault);
        if attached == report.attachment {
            self.keep_present(vault, doc, &report.present);
        }
        let readers = self.readers(vault);
        if let Some(record) = self.state.vaults.get_mut(vault)
            && record.doc == Some(doc)
        {
            let mut changed = false;
            for device in &report.undeclined {
                changed |= record.declined.remove(device).is_some();
            }
            for (source, cost) in &report.declined {
                changed |= match source {
                    // With no room, the decline lasts only this run.
                    Source::Device(device) => {
                        make_room(&mut record.declined, device, readers.as_ref())
                            && record.declined.insert(*device, *cost) != Some(*cost)
                    }
                    Source::Account(account) => {
                        keep_declined(&mut record.declined_from, account, *cost, readers.as_ref())
                    }
                };
            }
            if let Some(own) = report.own_head {
                record.own_head = Some(own);
                changed = true;
            }
            if changed {
                self.state_dirty = true;
            }
            let vouched = record.vouched.map(|v| v.hash);
            let slot = self.slot(vault);
            // Read before a new report's cell can take its place, so what
            // an earlier merge that timed out did isn't lost unread.
            slot.settle_late();
            if report.changed_by_merge {
                if let Some(before) = report.held
                    && vouched == Some(before)
                {
                    // A merge known to have changed the vault keeps the
                    // hold waiting for its save, whatever a later one does.
                    let late = report
                        .late
                        .clone()
                        .filter(|_| slot.hold.as_ref().is_none_or(|hold| hold.late.is_some()));
                    slot.hold = Some(Hold { before, late });
                } else {
                    // The engine has vouched for another file since the
                    // merge began: publish what it saved.
                    slot.dirty = true;
                }
            }
            slot.settle_late();
        }
    }

    fn round_done(&mut self, vault: &VaultId, doc: DocId, report: RoundReport) {
        self.keep_round_effects(vault, doc, &report);
        let readers = self.readers(vault);
        let lines = report.lines;
        let slot = self.slot(vault);
        slot.memo = report.memo;
        if slot.resets.unlocks != slot.resets_at_start.unlocks {
            slot.memo.unlocked();
        }
        if slot.resets.file_changes != slot.resets_at_start.file_changes {
            slot.memo.publish_mismatch = None;
        }
        if report.more {
            slot.dirty = true;
        }
        slot.merging = false;
        if report.kind == round::RoundKind::Full {
            slot.pending_heads = report.pending_heads;
            if report.failed.is_none() {
                slot.publish = report.publish;
            }
        }
        for key in report.cleared {
            slot.clear(key);
        }
        for (key, problem) in report.raised {
            slot.raise(key, problem, readers.as_ref());
        }
        if let Some(at) = report.merged_at_ms {
            slot.last_merged_at_ms = Some(at);
        }
        self.lines(vault, lines);
        if report.failed == Some(TransportError::NodeLost) {
            self.node_lost();
        }
    }

    // ---- status ----------------------------------------------------------

    /// Offers the current state for writing, returning its sequence.
    fn snapshot(&mut self) -> u64 {
        self.state_dirty = false;
        self.state_sequence += 1;
        self.persister
            .offer(self.state_sequence, self.state.encode());
        self.state_sequence
    }

    fn publish(&mut self) {
        if self.state_dirty && !self.stopped {
            self.snapshot();
            let persister = self.persister.clone();
            let dir = self.config.state_dir.clone();
            let me = self.me.clone();
            drop(tokio::task::spawn_blocking(move || {
                Self::send(&me, Input::Persisted(persister.flush(&dir)));
            }));
        }
        let vaults: Vec<VaultId> = self.slots.keys().cloned().collect();
        for vault in vaults {
            let status = self.vault_status(&vault);
            self.board.set_vault(&vault, status);
        }
        self.board.set_node(self.node_status());
        let version = self.account_version;
        self.board.set_account(version, || self.account_status());
    }

    fn wall_ms(&self, at: Instant) -> u64 {
        let ahead = at.saturating_duration_since(Instant::now());
        self.now_ms()
            .saturating_add(u64::try_from(ahead.as_millis()).unwrap_or(u64::MAX))
    }

    fn node_status(&self) -> NodeStatus {
        let phase = match &self.node {
            Node::Unbound => NodePhase::Unbound,
            Node::Binding { .. } => NodePhase::Binding,
            Node::Bound { running, .. } => NodePhase::Bound {
                node: running.transport.node_id(),
            },
            Node::Waiting { reason, retry_at } => NodePhase::Waiting {
                reason: *reason,
                retry_at_ms: Some(self.wall_ms(*retry_at)),
            },
            Node::Suspended => NodePhase::Suspended,
            Node::ShutDown => NodePhase::ShutDown,
        };
        NodeStatus {
            phase,
            problems: self.node_problems.iter().copied().collect(),
        }
    }

    fn vault_status(&self, vault: &VaultId) -> VaultSyncStatus {
        let Some(slot) = self.slots.get(vault) else {
            return VaultSyncStatus::off();
        };
        let wanted = self.wanted_doc(vault).is_some();
        let from_node = || match &self.node {
            Node::Waiting { reason, retry_at } => Phase::Waiting {
                reason: *reason,
                retry_at_ms: Some(self.wall_ms(*retry_at)),
            },
            Node::Suspended => Phase::Waiting {
                reason: WaitReason::Suspended,
                retry_at_ms: None,
            },
            Node::ShutDown => Phase::Off,
            Node::Bound { device: None, .. } => Phase::Waiting {
                reason: WaitReason::NotEnrolled,
                retry_at_ms: None,
            },
            Node::Unbound | Node::Binding { .. } | Node::Bound { .. } => Phase::Starting,
        };
        let record = self.state.vaults.get(vault);
        let phase = match slot.phase {
            SlotPhase::Off if wanted => from_node(),
            SlotPhase::Off => Phase::Off,
            SlotPhase::Starting(_) => Phase::Starting,
            SlotPhase::Running(_) => Phase::Running {
                peers: slot
                    .peers
                    .iter()
                    .map(|(node, peer)| PeerPresence {
                        node: *node,
                        connected: peer.connected,
                    })
                    .collect(),
            },
            SlotPhase::Waiting {
                reason, retry_at, ..
            } => Phase::Waiting {
                reason,
                retry_at_ms: Some(self.wall_ms(retry_at)),
            },
            SlotPhase::NeedsPairing(_) => Phase::NeedsPairing,
            SlotPhase::Leaving(_) => Phase::Leaving,
            SlotPhase::Removing(_) => Phase::Removing,
        };
        let merge = if slot.merging {
            MergeStatus::Merging
        } else if slot.pending_heads > 0 {
            MergeStatus::PendingUnlock {
                heads: slot.pending_heads,
            }
        } else {
            MergeStatus::UpToDate
        };
        let mut problems = slot.problems.clone();
        let now = Instant::now();
        let tunables = &self.config.tunables;
        for (node, peer) in &slot.peers {
            if let Some((since, since_ms)) = peer.failing_since
                && peer.connected
                && peer.failures >= tunables.rounds_failing_min_failures
                && now.saturating_duration_since(since) >= tunables.rounds_failing_after
            {
                let failing = SyncProblem::RoundsFailing {
                    peer: *node,
                    since_ms,
                };
                problems.push((ProblemKey::RoundsFailing(*node), failing));
            }
        }
        cap_problems(&mut problems, self.readers(vault).as_ref());
        VaultSyncStatus {
            phase,
            merge,
            publish: slot.publish,
            kdf_changes: slot
                .memo
                .kdf_pending
                .values()
                .map(|pending| pending.change.clone())
                .collect(),
            problems: problems.into_iter().map(|(_, problem)| problem).collect(),
            last_merged_at_ms: slot.last_merged_at_ms,
            own_copy: record.and_then(|r| r.own_head.as_ref()).map(|own| own.copy),
            // Nothing is claimed while a merge waits for the engine's save.
            // Only the account's own devices' copies: the client counts them
            // to tell whether a device's copy can go, and another account's
            // is no copy of this one's.
            merged_copies: slot.hold.is_none().then(|| {
                slot.merged_copies
                    .iter()
                    .filter(|(device, _)| {
                        self.roster
                            .as_deref()
                            .is_some_and(|roster| roster.contains(&(**device).into()))
                    })
                    .map(|(device, (_, copy))| (*device, *copy))
                    .collect()
            }),
        }
    }
}

/// Answers each caller waiting for this device's keys to be read.
fn signing_key(device: Option<&DeviceSyncKeys>) -> Option<[u8; SIGNING_PUBLIC_KEY_BYTES]> {
    device.map(DeviceSyncKeys::signing_public_key)
}

fn answer_all(waiters: Vec<Reply<()>>) {
    for waiter in waiters {
        let _ = waiter.send(Ok(()));
    }
}

/// Asks each of `peers` whether its store holds `entry` whole, asking a
/// peer again `retry` after it couldn't be reached or stopped answering,
/// and calls `held` with each that says it does, as it says so; whether it
/// counts is the caller's to judge. Runs until every peer has said so, so
/// the caller bounds it.
async fn ask_holders<T: Transport>(
    transport: &Arc<T>,
    peers: Vec<NodeId>,
    entry: ContentHash,
    retry: std::time::Duration,
    held: impl Fn(NodeId),
) {
    let mut asking = JoinSet::new();
    for peer in peers {
        let transport = Arc::clone(transport);
        asking.spawn(async move {
            while transport.held_by(peer, entry).await.is_err() {
                tokio::time::sleep(retry).await;
            }
            peer
        });
    }
    while let Some(answer) = asking.join_next().await {
        if let Ok(peer) = answer {
            held(peer);
        }
    }
}

/// The write ticket of the open document `doc`, and what it gives.
async fn doc_ticket<T: Transport>(
    timeout: std::time::Duration,
    transport: &T,
    doc: DocId,
) -> Result<(Zeroizing<String>, WriteAccess), VerbError> {
    let ticket = Zeroizing::new(answer(timeout, transport.share_ticket(doc)).await?);
    let access = transport
        .write_access(ticket.as_bytes())
        .ok_or(VerbError::Transport(TransportError::InvalidTicket))?;
    Ok((ticket, access))
}

/// A transport call's answer for a verb: its own error, or a timeout as a
/// failure.
async fn answer<R>(
    timeout: std::time::Duration,
    call: impl Future<Output = Result<R, TransportError>>,
) -> Result<R, VerbError> {
    match tokio::time::timeout(timeout, call).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(e)) => Err(VerbError::Transport(e)),
        Err(_) => Err(VerbError::Transport(TransportError::Failed)),
    }
}

fn from_identity(e: IdentityError) -> WaitReason {
    match e {
        IdentityError::Locked => WaitReason::IdentityLocked,
        IdentityError::Failed(_) => WaitReason::IdentityFailed,
    }
}

/// This device's sync keys: `None` until it is enrolled.
async fn read_device_keys(
    identity: Arc<dyn crate::host::SyncIdentityStore>,
    gate: &Gate,
    timeout: std::time::Duration,
) -> Result<Option<Arc<DeviceSyncKeys>>, WaitReason> {
    match gate
        .call(None, Trait::Identity, timeout, move || {
            identity.device_keys()
        })
        .await
    {
        Called::Done(Ok(device)) => Ok(device),
        Called::Done(Err(e)) => Err(from_identity(e)),
        Called::TimedOut | Called::Busy | Called::Panicked => Err(WaitReason::IdentityFailed),
    }
}

/// Reads (or makes) the node's identity and binds it.
async fn bind<B: TransportBinder>(
    identity: Arc<dyn crate::host::SyncIdentityStore>,
    binder: Arc<B>,
    gate: Gate,
    tunables: crate::config::Tunables,
    sink: EventSink,
    mut unwanted: oneshot::Receiver<()>,
) -> Result<(Arc<B::Transport>, Option<Arc<DeviceSyncKeys>>), WaitReason> {
    let timeout = tunables.foreign_call_timeout;
    let store = Arc::clone(&identity);
    let secret = match gate
        .call(None, Trait::Identity, timeout, move || store.load())
        .await
    {
        Called::Done(Ok(Some(secret))) => secret,
        // Only a store that says it has none may get a new one.
        Called::Done(Ok(None)) => {
            let secret = binder
                .new_node_secret()
                .map_err(|_| WaitReason::BindFailed)?;
            let copy = NodeSecret::new(Zeroizing::new(secret.expose().to_vec()));
            let store = Arc::clone(&identity);
            match gate
                .call(None, Trait::Identity, timeout, move || store.store(&copy))
                .await
            {
                Called::Done(Ok(())) => secret,
                Called::Done(Err(e)) => return Err(from_identity(e)),
                _ => return Err(WaitReason::IdentityFailed),
            }
        }
        Called::Done(Err(e)) => return Err(from_identity(e)),
        Called::TimedOut | Called::Busy | Called::Panicked => {
            return Err(WaitReason::IdentityFailed);
        }
    };
    // Not enrolled yet: the node still runs, for the account's own work
    // (pairing, the fleet document), and vault documents wait.
    let device = read_device_keys(identity, &gate, timeout).await?;
    // Given up on while it read those: it opens nothing, and the bind that
    // took its place doesn't wait for it. Nobody reads the reason.
    if unwanted.try_recv() == Err(oneshot::error::TryRecvError::Closed) {
        return Err(WaitReason::BindFailed);
    }
    match tokio::time::timeout(tunables.transport_call_timeout, binder.bind(secret, sink)).await {
        Ok(Ok(transport)) => Ok((transport, device)),
        Ok(Err(TransportError::Offline)) => Err(WaitReason::Offline),
        _ => Err(WaitReason::BindFailed),
    }
}

/// The device a problem is about, if it is another account's.
fn others_device(key: &ProblemKey, readers: Option<&VaultReaders>) -> Option<DeviceId> {
    match key {
        ProblemKey::Owner(device) if readers.is_some_and(|r| !r.is_own(&device.into())) => {
            Some(*device)
        }
        _ => None,
    }
}

/// Drops problems past the cap: those of other accounts' devices before any
/// of this account's, from whichever account has the most of them, and the
/// oldest first. So however many devices an account lists, it hides nobody
/// else's.
fn cap_problems(problems: &mut Vec<(ProblemKey, SyncProblem)>, readers: Option<&VaultReaders>) {
    while problems.len() > MAX_PROBLEMS_PER_VAULT {
        let theirs: Vec<(usize, DeviceId)> = problems
            .iter()
            .enumerate()
            .filter_map(|(i, (key, _))| Some((i, others_device(key, readers)?)))
            .collect();
        // A device several accounts list counts with the one with fewest, so
        // listing someone else's doesn't make its problem go sooner. One no
        // account lists any more goes first.
        let crowd = |device: &DeviceId| {
            let listing = |roster: &Roster, device: &DeviceId| {
                (roster.devices().iter()).any(|d| d.device_id() == FleetDeviceId::from(device))
            };
            readers
                .into_iter()
                .flat_map(|readers| readers.others().iter())
                .filter(|(_, roster)| listing(roster, device))
                .map(|(_, roster)| theirs.iter().filter(|(_, d)| listing(roster, d)).count())
                .min()
                .unwrap_or(usize::MAX)
        };
        let goes = theirs
            .iter()
            .min_by_key(|(i, device)| (std::cmp::Reverse(crowd(device)), *i))
            .map_or(0, |(i, _)| *i);
        problems.remove(goes);
    }
}

/// Whether a vault's per-device `record` has a place for `device`, dropping
/// devices whose copies are no longer read if it is full. The account's own
/// devices and other accounts' have places of their own, so neither takes
/// the others'. Until the account's devices are known, none is known to
/// have left, so nothing goes.
fn make_room<V>(
    record: &mut BTreeMap<DeviceId, V>,
    device: &DeviceId,
    readers: Option<&VaultReaders>,
) -> bool {
    if record.contains_key(device) {
        return true;
    }
    let is_own = |device: &DeviceId| readers.is_none_or(|readers| readers.is_own(&device.into()));
    let has_place = |record: &BTreeMap<DeviceId, V>| {
        let share = if is_own(device) {
            MAX_ACCEPTED_OWN
        } else {
            MAX_ACCEPTED_FROM_OTHERS
        };
        let taken = record.keys().filter(|d| is_own(d) == is_own(device));
        taken.count() < share && record.len() < MAX_ACCEPTED
    };
    if has_place(record) {
        return true;
    }
    if let Some(readers) = readers {
        record.retain(|d, _| readers.names(&d.into()));
    }
    has_place(record)
}

/// Records in `declined` that the user declined `cost` from `account`,
/// returning whether that is new. Accounts no longer on the vault's list go
/// only when their places are needed: one that comes back is still declined
/// what it was.
fn keep_declined(
    declined: &mut BTreeMap<KeyId, BTreeSet<KdfCostId>>,
    account: &AccountIdentity,
    cost: KdfCostId,
    readers: Option<&VaultReaders>,
) -> bool {
    let id = account_id(account);
    let full = |declined: &BTreeMap<_, _>| {
        !declined.contains_key(&id) && declined.len() >= MAX_DECLINED_ACCOUNTS
    };
    if full(declined)
        && let Some(readers) = readers
    {
        let listed: BTreeSet<KeyId> = (readers.others().iter())
            .map(|(account, _)| account_id(account))
            .collect();
        declined.retain(|id, _| listed.contains(id));
    }
    if full(declined) {
        return false;
    }
    let costs = declined.entry(id).or_default();
    costs.len() < MAX_DECLINED_PER_ACCOUNT && costs.insert(cost)
}

/// The writers `read` counts as the account's current devices.
fn device_authors(read: &FleetRead) -> BTreeSet<AuthorId> {
    read.view
        .devices
        .iter()
        .map(|device| AuthorId(device.enrolment.author_id()))
        .collect()
}

/// Logs the writers `outcome` found over their allowance that `over`, the
/// last read's, didn't hold, and takes them as `over`: a device by name;
/// writers the account doesn't count, which anyone with the write ticket
/// can make any number of, in one line.
fn log_over_allowance(
    board: &Arc<Board>,
    over: &mut BTreeSet<AuthorId>,
    outcome: &ReadOutcome,
    now_ms: u64,
) {
    let devices = device_authors(&outcome.read);
    let newly: Vec<AuthorId> = outcome
        .fetching
        .over_allowance
        .difference(over)
        .copied()
        .collect();
    let others_already = over.iter().any(|a| !devices.contains(a));
    let others_newly = newly.iter().any(|a| !devices.contains(a));
    let named = newly.iter().filter(|a| devices.contains(a)).map(Some);
    let others = (others_newly && !others_already).then_some(None);
    for author in named.chain(others) {
        board.activity(SyncActivity {
            at_ms: now_ms,
            vault_token: None,
            kind: ActivityKind::FleetWriterOverAllowance,
            peer_prefix: author.map(|author| redact::id_prefix(&author.0)),
            hash_prefix: None,
            count: None,
        });
    }
    over.clone_from(&outcome.fetching.over_allowance);
}

#[cfg(test)]
mod tests {
    use keys_account::enrolment::ENROLMENT_BYTES;
    use keys_account::{DeviceEnrolment, EnrolmentRequest};
    use keys_pairing::{AccountKeys, DeviceKeys};

    use super::*;

    /// A new account listing `count` new devices, with their ids.
    fn listing(count: usize) -> (keys_account::AccountIdentity, Roster, Vec<DeviceId>) {
        let key = || {
            keys_pairing::keys::ed25519_half(
                &DeviceKeys::generate().expect("rng").public_keys().signing,
            )
        };
        let (account, _) = AccountKeys::generate().expect("rng");
        let identity = account.public_keys().identity;
        let enrolments: Vec<_> = (0..count)
            .map(|_| {
                let device = DeviceKeys::generate().expect("rng");
                let request = EnrolmentRequest::sign(&device, key(), key());
                DeviceEnrolment::sign(&account, &request).expect("enrols")
            })
            .collect();
        let ids = enrolments
            .iter()
            .map(|e| DeviceId::from(e.device_id()))
            .collect();
        let forms: Vec<_> = enrolments.iter().map(DeviceEnrolment::to_bytes).collect();
        let roster = Roster::open(
            &identity,
            forms.iter().map(<[u8; ENROLMENT_BYTES]>::as_slice),
        )
        .expect("roster");
        (identity, roster, ids)
    }

    #[test]
    fn other_accounts_devices_leave_room_for_the_accounts_own() {
        let (_, own, mine) = listing(1);
        let (them, theirs, listed) = listing(2);
        let mut others = OtherAccounts::default();
        others.insert(them, theirs).expect("few enough");
        let readers = VaultReaders::new(Arc::new(own), Arc::new(others));
        let readers = Some(&readers);
        // Their devices' places all taken, but for one, by ones they still
        // list or did.
        let mut record: BTreeMap<_, _> = (0..MAX_ACCEPTED_FROM_OTHERS - 1)
            .map(|i| (DeviceId([u8::try_from(i).expect("fits"); 32]), 0u64))
            .collect();
        assert!(make_room(&mut record, &listed[0], readers));
        record.insert(listed[0], 0);
        assert!(make_room(&mut record, &mine[0], readers), "an own place");
        assert_eq!(record.len(), MAX_ACCEPTED_FROM_OTHERS);

        // One more of theirs drops the ones no longer listed, and only then.
        assert!(make_room(&mut record, &listed[1], readers));
        assert_eq!(record.keys().collect::<Vec<_>>(), [&listed[0]]);
    }

    #[test]
    fn declines_of_accounts_off_the_list_go_only_when_places_are_needed() {
        let (_, own, _) = listing(1);
        let (listed, theirs, _) = listing(1);
        let mut others = OtherAccounts::default();
        others.insert(listed, theirs).expect("few enough");
        let readers = VaultReaders::new(Arc::new(own), Arc::new(others));
        let readers = Some(&readers);
        let cost = |c| KdfCostId([c; 32]);
        let mut declined = BTreeMap::new();
        assert!(keep_declined(&mut declined, &listed, cost(1), readers));
        assert!(!keep_declined(&mut declined, &listed, cost(1), readers));
        for _ in 1..MAX_DECLINED_ACCOUNTS {
            let (gone, _, _) = listing(0);
            assert!(keep_declined(&mut declined, &gone, cost(1), readers));
        }
        assert_eq!(declined.len(), MAX_DECLINED_ACCOUNTS);

        let (another, _, _) = listing(0);
        assert!(keep_declined(&mut declined, &another, cost(2), readers));
        let kept: BTreeSet<_> = [account_id(&listed), account_id(&another)].into();
        assert_eq!(declined.keys().copied().collect::<BTreeSet<_>>(), kept);
    }

    #[test]
    fn other_accounts_problems_hide_none_of_the_accounts_own() {
        let (_, own, mine) = listing(1);
        let readers = VaultReaders::new(Arc::new(own), Arc::default());
        let failed = |owner: DeviceId| SyncProblem::MergeFailed {
            owner,
            reason: crate::status::MergeFailure::NotServed,
        };
        let mut slot = Slot::new();
        slot.raise(ProblemKey::Owner(mine[0]), failed(mine[0]), Some(&readers));
        for i in 0..=MAX_PROBLEMS_PER_VAULT {
            let theirs = DeviceId([u8::try_from(i).expect("fits"); 32]);
            slot.raise(ProblemKey::Owner(theirs), failed(theirs), Some(&readers));
        }
        assert_eq!(slot.problems.len(), MAX_PROBLEMS_PER_VAULT);
        assert_eq!(slot.problems[0].1, failed(mine[0]));
    }

    #[test]
    fn one_accounts_problems_hide_none_of_a_third_accounts() {
        let (_, own, _) = listing(1);
        let (hostile, theirs, many) = listing(MAX_PROBLEMS_PER_VAULT);
        let (honest, few, one) = listing(1);
        let mut others = OtherAccounts::default();
        others.insert(hostile, theirs).expect("few enough");
        others.insert(honest, few).expect("few enough");
        let readers = VaultReaders::new(Arc::new(own), Arc::new(others));
        let refused = |owner: DeviceId| SyncProblem::MergeFailed {
            owner,
            reason: crate::status::MergeFailure::NotServed,
        };
        let mut slot = Slot::new();
        for device in one.iter().chain(&many).chain(&many) {
            slot.raise(ProblemKey::Owner(*device), refused(*device), Some(&readers));
        }
        assert_eq!(slot.problems.len(), MAX_PROBLEMS_PER_VAULT);
        assert_eq!(slot.problems[0].1, refused(one[0]));
    }

    #[test]
    fn a_full_own_share_leaves_other_accounts_theirs() {
        let (_, own, mine) = listing(MAX_ACCEPTED_OWN + 1);
        let (them, theirs, listed) = listing(1);
        let mut others = OtherAccounts::default();
        others.insert(them, theirs).expect("few enough");
        let readers = VaultReaders::new(Arc::new(own), Arc::new(others));
        let mut record: BTreeMap<_, _> = mine[..MAX_ACCEPTED_OWN]
            .iter()
            .map(|d| (*d, 0u64))
            .collect();
        assert!(!make_room(
            &mut record,
            &mine[MAX_ACCEPTED_OWN],
            Some(&readers)
        ));
        assert!(make_room(&mut record, &listed[0], Some(&readers)));
        assert_eq!(record.len(), MAX_ACCEPTED_OWN, "nobody lost a place");
    }

    #[test]
    fn the_persister_writes_only_the_newest_snapshot() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let persister = Persister::default();
        let state = |n: u8| {
            let mut state = PersistedState::default();
            let vault = VaultId::new(format!("v{n}")).expect("vault");
            state
                .vaults
                .insert(vault, state_file::VaultRecord::default());
            state.encode()
        };
        persister.offer(2, state(2));
        // An older snapshot offered late is ignored.
        persister.offer(1, state(1));
        assert_eq!(
            persister.flush(dir.path()),
            Flushed {
                sequence: 2,
                ok: true
            }
        );
        assert!(matches!(state_file::load(dir.path()), Loaded::Read(s)
            if s.vaults.keys().any(|v| v.as_str() == "v2")));

        // A failed write leaves the next one to write the newest.
        let missing = dir.path().join("file-not-dir");
        std::fs::write(&missing, b"x").expect("write");
        persister.offer(3, state(3));
        assert_eq!(
            persister.flush(&missing),
            Flushed {
                sequence: 3,
                ok: false
            }
        );
        assert_eq!(
            persister.flush(dir.path()),
            Flushed {
                sequence: 3,
                ok: true
            }
        );
        // Nothing newer: nothing written.
        assert_eq!(
            persister.flush(dir.path()),
            Flushed {
                sequence: 3,
                ok: true
            }
        );
    }
}
