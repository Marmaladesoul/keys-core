//! The service a client holds: verbs that enqueue, and status that reads a
//! published snapshot.
//!
//! No verb blocks on the core's actor. Those with an answer (a document id,
//! a ticket) are async and resolve when the actor has one; the rest return
//! at once. [`SyncService::status`] and [`SyncService::node_status`] never
//! touch the actor. So any of them is safe to call from anywhere, including
//! from inside an observer callback.

use std::sync::Arc;

use keys_account::Roster;
use keys_account::fleet::{
    AccountFull, CurrentPassword, FleetRecord, HeadHash, PersonId, RecoveryChangeId, SwitchIntent,
    SwitchIntentRefused,
};
use keys_account::friendship::FriendshipPlace;
use keys_pairing::{AccountKeys, DeviceVaultKey};
use tokio::sync::{mpsc, oneshot};

use crate::actor::{self, Input, ReleaseAsked};
use crate::board::Board;
use crate::config::SyncConfig;
use crate::engine::{IngestOutcome, VaultEngine};
use crate::first_copy::{CopyOpener, FirstCopy, FirstCopyRefused};
use keys_account::fleet::VaultId as FleetVaultId;

use crate::fleet::{AccountConfig, AccountStatus};
use crate::friends::{FriendshipRefused, PersonEnded, Tended};
use crate::host::SyncHost;
use crate::ids::{ContentHash, DeviceId, DocId, VaultId};
use crate::index::{IndexOutcome, IndexVault, IndexVaultError, TakePart, TakenPart};
use crate::keyfile::SealedFactors;
use crate::password::{ChangePassword, PasswordAsked, PasswordError, PasswordOf};
use crate::rekey::{RekeyOffer, RekeyRefused, RekeyVault, RekeyVaultError, RekeyedVault};
use crate::round::AdoptionSave;
use crate::status::{MergeFailure, NodeStatus, RefusalKind, VaultSyncStatus, WaitReason};
use crate::succession::{Asked, FleetMove, LostOrStolen, RemoveDevice, RemoveDeviceError};
use crate::switch::{
    SwitchOffRefused, SwitchOn, SwitchOnError, SwitchedOn, SwitchedOnVault, TakeUpRefused,
};
use crate::transport::TransportBinder;

/// What the client wants for one vault, from its registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultSyncWanted {
    pub vault: VaultId,
    /// The vault's document, once it has one.
    pub doc: Option<DocId>,
    /// Whether sync is on.
    pub enabled: bool,
    /// The vault's id in the account's vault index, once the client has
    /// one ([`SyncService::index_vault`], [`SyncService::take_part`]). The
    /// core acts on the index's entry for the vault's document (its
    /// standing, a release) only when it is this vault's.
    pub fleet_vault: Option<FleetVaultId>,
}

/// Something on the platform changed that may let sync make progress.
/// Hints carry no logic: each prompts a reconcile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncHint {
    /// The screen unlocked, so a locked identity store may now be readable.
    ScreenUnlocked,
    /// The network path changed, or the device woke: what peers had before
    /// no longer counts as the account's latest, so a client that doesn't
    /// give this on waking may take a vault up from an old read.
    NetworkChanged,
    /// The app came to the foreground.
    AppForeground,
    /// The app went to the background: the node shuts down until the next
    /// foreground.
    AppBackground,
    /// A watcher saw the vault's file change before the engine did.
    FileMayHaveChanged(VaultId),
}

/// Why a verb couldn't be done.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum VerbError {
    /// Two vaults would share one document.
    #[error("another vault already uses that document")]
    DocInUse,
    /// The vault has no document.
    #[error("the vault has no document")]
    NoDoc,
    /// The node isn't running, and why.
    #[error("the sync node isn't running ({0:?})")]
    NodeUnavailable(WaitReason),
    /// The transport refused.
    #[error("the transport refused: {0}")]
    Transport(crate::transport::TransportError),
    /// The state file couldn't be written, so a removal couldn't be made
    /// durable and wasn't started.
    #[error("the state file couldn't be written")]
    StateUnwritable,
    /// Too many removals are unfinished.
    #[error("too many removals are unfinished")]
    TooManyRemovals,
    /// More vaults than the core keeps records for.
    #[error("too many vaults")]
    TooManyVaults,
    /// The account's latest read shows it holds the most it may of what
    /// this would add ([`keys_account::fleet::MAX_ACCOUNT_DEVICES`],
    /// [`keys_account::fleet::MAX_ACCOUNT_VAULTS`]): nothing was made or
    /// shared. Only adding is refused; the client says the account holds
    /// the most it can.
    #[error(transparent)]
    AccountFull(AccountFull),
    /// The vault was removed before this pairing finished, or no one was
    /// still waiting for its answer; a document the vault didn't already
    /// hold was let go.
    #[error("the vault was removed, or the caller stopped waiting")]
    Superseded,
    /// A create or join for the vault is still running: one at a time.
    #[error("a create or join for the vault is still running")]
    PairingInFlight,
    /// No KDF change from that device for that copy is waiting: it was
    /// answered already, the device has written another copy since, or the
    /// copy kept for it no longer matches.
    #[error("no such KDF change is waiting")]
    NoSuchKdfChange,
    /// The vault is locked (no engine is attached), so the change can't be
    /// adopted now.
    #[error("the vault is locked")]
    VaultLocked,
    /// The vault's key isn't available now.
    #[error("the vault's key isn't available")]
    KeyUnavailable,
    /// The key provider has no key saved for the vault, or can't read its
    /// keyfile: asking again won't help until the user sees to it.
    #[error("the vault's key factors can't be used")]
    KeyFactorsUnusable,
    /// The vault opens without a keyfile, and only a vault with one is
    /// synced: it is given no document or ticket, isn't indexed, and
    /// publishes nothing ([`crate::PublishStatus::KeyfileRequired`]). The
    /// client gives it a keyfile first.
    #[error("the vault has no keyfile")]
    KeyfileRequired,
    /// The vault isn't syncing (its document isn't open), so nothing can be
    /// decided about its peers' copies now.
    #[error("the vault isn't syncing")]
    NotRunning,
    /// The engine refused the copy while adopting it.
    #[error("the copy was refused ({0:?})")]
    AdoptRefused(RefusalKind),
    /// The engine failed while adopting the copy; the change stays waiting.
    #[error("adopting the copy failed ({0:?})")]
    AdoptFailed(MergeFailure),
    /// No account has been named ([`SyncService::set_account`]).
    #[error("no account has been named")]
    NoAccount,
    /// This device isn't enrolled in the account yet, so it has no key to
    /// sign with.
    #[error("this device isn't enrolled")]
    NotEnrolled,
    /// The record can't be written as given: an account record that isn't
    /// this account's, say.
    #[error("the record can't be sealed as given")]
    Unsealable,
    /// This device has used every sequence in the fleet document.
    #[error("no sequence is left")]
    SequenceExhausted,
    /// The account's latest fleet read, a complete one, signs no epoch on
    /// this vault's document for the vault the client's list names it as
    /// ([`VaultSyncWanted::fleet_vault`]). From a release, that read is from
    /// after this device's latest fleet write (one that timed out may still
    /// land later), and the account isn't known to have moved the vault to
    /// another document ([`Self::MovedOn`]): if the account indexes it, name
    /// it by the id [`SyncService::take_part`] returns first; if not, no
    /// device's guard counts a holding of it, so [`SyncService::remove`] is
    /// the verb. From
    /// [`SyncService::share_ticket`]: the vault left the account
    /// ([`crate::PublishStatus::NotIndexed`]), so its document is shared
    /// with no one.
    #[error("the fleet document names no vault on this document")]
    NotInFleet,
    /// The account's fleet document hasn't been read enough yet (nothing read
    /// since it was named, the latest read missed entries, the node is still
    /// being started, a fleet write of this device's isn't in it yet, or, to
    /// take up a vault switched on here, no peer has synced it with this
    /// device since the node started or the network changed), so what the
    /// verb needs from it can't be told. Ask again once it has been read;
    /// [`SyncService::remove`] is not the answer to this.
    #[error("the fleet document hasn't been read enough yet")]
    FleetUnread,
    /// The account has moved the vault to another document (a re-key), so
    /// nothing more goes to the one it syncs on here: take the re-key up
    /// ([`SyncService::rekeyed_factors`]) first. If it can't be (this device
    /// was left out of it, or nobody syncs the new document),
    /// [`SyncService::remove`] lets the vault go: no guard counts a holding
    /// of an earlier epoch.
    #[error("the account has moved the vault to another document")]
    MovedOn,
    /// The account has no other current device to hear a release.
    #[error("no other device is in the account")]
    NoOtherDevice,
    /// No other current device said it holds the release, or the fleet
    /// document couldn't be read whole after one did, before the deadline;
    /// or by that read none that did counts any more (removed, or, for
    /// [`SyncService::release_switched_off`] and
    /// [`SyncService::release_if_held_elsewhere`], no longer vouching).
    /// Nothing was removed. The release stands; the vault keeps
    /// syncing until it is asked again.
    #[error("no other device has the release yet")]
    ReleaseUnseen,
    /// A release of the vault is already waiting to be heard.
    #[error("a release of the vault is already waiting")]
    ReleaseInFlight,
    /// The account is already moving to a new fleet document: a removal is
    /// running or cut short, a move made elsewhere is being followed, or a
    /// move waits for the client to name it. Nothing cancels a move: one
    /// cut short is finished by asking again for the very same move (the
    /// same devices, authority and vaults), or gives way once a read names
    /// another successor.
    #[error("the account is already moving to a new fleet document")]
    MoveInFlight,
    /// Another engine call held the vault, so nothing was tried: the change
    /// stays as it was, and can be adopted again later, on the client's own
    /// timer: no status change follows to prompt it.
    #[error("the vault was busy")]
    VaultBusy,
    /// The service has shut down.
    #[error("the sync service has shut down")]
    ShutDown,
    /// A re-key can't be taken up as asked ([`crate::rekey`]).
    #[error(transparent)]
    Rekey(#[from] RekeyRefused),
    /// A vault switched on for this device can't be taken up as asked
    /// ([`crate::switch`]).
    #[error(transparent)]
    TakeUp(#[from] TakeUpRefused),
    /// No first copy of the vault was taken ([`crate::first_copy`]).
    #[error(transparent)]
    FirstCopy(#[from] FirstCopyRefused),
    /// A switch intent can't be written as asked ([`crate::switch`]).
    #[error(transparent)]
    SwitchIntent(#[from] SwitchIntentRefused),
    /// A vault switched off for this device isn't let go yet
    /// ([`crate::switch`]), or one let go here only if it's held elsewhere
    /// isn't.
    #[error(transparent)]
    SwitchOff(#[from] SwitchOffRefused),
    /// A friendship can't be made, joined or ended as asked
    /// ([`crate::friends`]).
    #[error(transparent)]
    Friendship(#[from] FriendshipRefused),
}

/// How a removal went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Removal {
    /// The document, its capability, its peers, this device's entries and
    /// the core's records for the vault are gone; its content goes at the
    /// node's next sweep.
    Done,
    /// The removal is recorded and finishes the next time the node runs,
    /// in this process or a later one.
    Pending,
}

/// The sync lifecycle service. One per process.
pub struct SyncService<B: TransportBinder> {
    inputs: mpsc::UnboundedSender<Input<B::Transport>>,
    board: Arc<Board>,
}

impl<B: TransportBinder> std::fmt::Debug for SyncService<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SyncService")
    }
}

impl<B: TransportBinder> SyncService<B> {
    /// Starts the service on the current tokio runtime. It does nothing
    /// until [`Self::set_desired`] says what the client wants (removals left
    /// unfinished by an earlier run aside, which it finishes).
    ///
    /// # Panics
    /// Outside a tokio runtime.
    #[must_use]
    pub fn start(config: SyncConfig, host: SyncHost, binder: B) -> Self {
        let board = Board::new(
            Arc::clone(&host.observer),
            config.tunables.activity_ring_capacity,
        );
        let inputs = actor::spawn(config, host, binder, Arc::clone(&board));
        Self { inputs, board }
    }

    fn send(&self, input: Input<B::Transport>) {
        // A closed channel means the service shut down; verbs then do
        // nothing, as documented on `shutdown`.
        let _ = self.inputs.send(input);
    }

    async fn ask<R>(
        &self,
        make: impl FnOnce(oneshot::Sender<Result<R, VerbError>>) -> Input<B::Transport>,
    ) -> Result<R, VerbError> {
        let (reply, answer) = oneshot::channel();
        self.inputs
            .send(make(reply))
            .map_err(|_| VerbError::ShutDown)?;
        answer.await.unwrap_or(Err(VerbError::ShutDown))
    }

    /// The client's whole list of what it wants. A vault left out is
    /// stopped, never deleted: only [`Self::remove`] deletes. A document
    /// stays with the vault that holds it until that vault is removed.
    ///
    /// # Errors
    /// Nothing is changed on any of them:
    /// - [`VerbError::DocInUse`] if two entries name one document, or an
    ///   entry names a document another vault's record or unfinished
    ///   removal holds;
    /// - [`VerbError::TooManyVaults`] past
    ///   [`MAX_VAULTS`](crate::state_file::MAX_VAULTS) entries;
    /// - [`VerbError::ShutDown`].
    ///
    /// Until the state file has been read (before the device's first
    /// unlock, on some platforms) this waits, and the list takes effect
    /// once it has: don't await it ahead of wiring up the hints.
    pub async fn set_desired(&self, wanted: Vec<VaultSyncWanted>) -> Result<(), VerbError> {
        self.ask(|reply| Input::SetDesired { wanted, reply }).await
    }

    /// The account's devices, which decide whose copies are read at all.
    /// Until it is set, nothing is fetched from any document. A device with
    /// an account names it instead ([`Self::set_account`]), and the roster
    /// then comes from the account's fleet document, read by the core: while
    /// an account is named, this is ignored.
    pub fn set_roster(&self, roster: Roster) {
        self.send(Input::SetRoster(Arc::new(roster)));
    }

    /// Names the account this device belongs to (or, with `None`, says it
    /// has none). The core then keeps the account's fleet document open
    /// whenever the node runs, reads it whenever it changes, and takes the
    /// roster from each read. Call it at launch, again once this device's
    /// enrolment is stored, and again after joining a document reported
    /// missing ([`crate::AccountPhase::Missing`], which this reopens).
    /// While none is named, until the one named is first read, and while
    /// the account moves to a new fleet document, a vault the list names an
    /// id in the account for publishes nothing
    /// ([`crate::PublishStatus::AwaitingFleetRead`]).
    ///
    /// This device's keys are read when the node binds, on each call here
    /// and on [`SyncHint::ScreenUnlocked`], and nowhere else. A call returns
    /// once they have been read and the state file holds the naming, so a
    /// fleet write may follow at once; if the read fails (the identity store
    /// locked, say), the keys held stay held and the call still returns,
    /// with the account named.
    ///
    /// Naming the move in [`crate::AccountStatus::moved`] (its document, key
    /// and identity, and its recovery key if it changes that) takes it up:
    /// this device accepts its epoch. Store the move only once that returns
    /// `Ok`. A move's document named while `moved` doesn't report it (it is
    /// still being followed, say) is named as a new account, accepting no
    /// epoch; if the move changes the recovery key, this device also
    /// forgets its friendships, as for any other account.
    ///
    /// To leave one account for another, forget the first
    /// ([`Self::forget_account`]) before naming the next: what this device
    /// remembers of its friendships is kept until then, whichever document
    /// is named under the same recovery key.
    ///
    /// # Errors
    /// [`VerbError::DocInUse`] if the document is a vault's;
    /// [`VerbError::MoveInFlight`] if it is that of a move to a new recovery
    /// code waiting here, named without that code's recovery key or as
    /// anything else but that move; [`VerbError::StateUnwritable`] if the
    /// naming couldn't be written down (the account is named regardless:
    /// name it again); [`VerbError::ShutDown`].
    pub async fn set_account(&self, account: Option<AccountConfig>) -> Result<(), VerbError> {
        self.ask(|reply| Input::SetAccount {
            account: account.map(Box::new),
            reply,
        })
        .await
    }

    /// The account's status: its fleet document's session and the newest
    /// read of it. Cheap; never waits on the core. A change is reported to
    /// the observer as a node change.
    #[must_use]
    pub fn account_status(&self) -> AccountStatus {
        self.board.account()
    }

    /// Creates a fleet document, for a new account. Name the account with
    /// it ([`Self::set_account`]) before writing to it. The node runs for
    /// this whether or not the device is enrolled.
    ///
    /// # Errors
    /// [`VerbError`].
    pub async fn create_fleet(&self) -> Result<DocId, VerbError> {
        self.ask(|reply| Input::CreateFleet { reply }).await
    }

    /// Joins the fleet document a ticket describes (the one a pairing
    /// bundle carries), with nothing downloaded by default.
    ///
    /// # Errors
    /// [`VerbError`].
    pub async fn join_fleet(&self, ticket: String) -> Result<DocId, VerbError> {
        self.ask(|reply| Input::JoinFleet { ticket, reply }).await
    }

    /// A ticket for the account's fleet document: its write secret, for a
    /// pairing bundle and nothing else. Refused, so no bundle goes, once the
    /// account has the most devices it may: ask before pairing begins
    /// ([`AccountStatus::room_for_device`]).
    ///
    /// # Errors
    /// [`VerbError::NoAccount`]; [`VerbError::FleetUnread`] before the
    /// account's first read (ask again); [`VerbError::AccountFull`] with
    /// [`AccountFull::Devices`]; or the transport's.
    pub async fn share_fleet(&self) -> Result<String, VerbError> {
        self.ask(|reply| Input::ShareFleet { reply }).await
    }

    /// Writes `record` to the fleet document as this device's: signed with
    /// its signing key at its next sequence there, and sealed under the
    /// fleet key. This device's writes land in the order they were made.
    ///
    /// # Errors
    /// [`VerbError::NoAccount`], [`VerbError::NotEnrolled`],
    /// [`VerbError::Unsealable`], [`VerbError::SequenceExhausted`],
    /// [`VerbError::ReleaseInFlight`] (a holding of a vault whose release is
    /// waiting to be heard: it would take the release's place),
    /// [`VerbError::MoveInFlight`] (the account is moving to a new fleet
    /// document, or the document read names a successor: write once the move
    /// is named; a removed device gets this until it forgets the account),
    /// [`VerbError::AccountFull`] with [`AccountFull::People`] (the invite of
    /// someone new, past the most the account may hold: ask first,
    /// [`AccountStatus::room_for_person`]), [`VerbError::FleetUnread`] (such
    /// an invite before the account's first read: ask again), or the
    /// transport's. Of a write that lands in a document the account
    /// has left (before any read showed the move), following the move
    /// carries over a holding, an invite or what this device is, where newer
    /// than its copy in the new document, and its pins,
    /// links and ends of People, where the new document lacks them; any other
    /// kind reaches the new document only if the device that moved the
    /// account had read it.
    pub async fn write_fleet(&self, record: FleetRecord) -> Result<(), VerbError> {
        self.ask(|reply| Input::WriteFleet {
            record: Box::new(record),
            reply,
        })
        .await
    }

    /// Makes the document of the account's friendship with `person`, whom
    /// this device has just verified, and links it in the fleet document.
    /// Returns its place, for the inviter to send down the verified session
    /// ([`keys_account::friendship::FriendshipBootstrap`]). Asked again
    /// (the session was cut, say), it returns the same place, but only for a
    /// friendship this service made or joined itself since it named the
    /// account, and only while the pin that counts has the keys this service
    /// pinned itself. Anything else is refused as
    /// [`FriendshipRefused::VerifyAgain`],
    /// after a relaunch and on another device too: only what this device did
    /// itself says who it verified.
    ///
    /// # Errors
    /// [`VerbError::Friendship`]; [`VerbError::FleetUnread`] until this
    /// device has read the Person's pin back, and the friendship they had
    /// here, if they are verified again (ask again shortly); or as
    /// [`Self::write_fleet`].
    pub async fn start_friendship(
        &self,
        person: PersonId,
        account: Arc<AccountKeys>,
    ) -> Result<FriendshipPlace, VerbError> {
        self.ask(|reply| Input::StartFriendship {
            person,
            account,
            reply,
        })
        .await
    }

    /// Joins the friendship with `person` at `place`, which their device
    /// sent down the verified session, and links it in the fleet document.
    /// Their device must be online.
    ///
    /// # Errors
    /// As [`Self::start_friendship`], and the transport's.
    pub async fn join_friendship(
        &self,
        person: PersonId,
        account: Arc<AccountKeys>,
        place: FriendshipPlace,
    ) -> Result<(), VerbError> {
        self.ask(|reply| Input::JoinFriendship {
            person,
            account,
            place: Box::new(place),
            reply,
        })
        .await
        .map(|_| ())
    }

    /// Writes, for every friendship, what the account owes it: a link by this
    /// device, where no current device's is left, its devices, where they
    /// have changed ([`crate::FriendshipStatus::owed`] says of both), and
    /// `name`, the name its person goes by, where the friend has another.
    /// Ask whenever the client unlocks, and when a friendship becomes owed
    /// or the name changes while it is. (The observer hears of the first as
    /// a node change.)
    ///
    /// # Errors
    /// [`VerbError::Unsealable`] if `account` isn't the account named, or
    /// the name isn't as [`keys_pairing::sanitize_display_name`] leaves one;
    /// otherwise as [`Self::write_fleet`]. Some records may have been
    /// written: ask again.
    pub async fn tend_friendships(
        &self,
        account: Arc<AccountKeys>,
        name: Option<String>,
    ) -> Result<Tended, VerbError> {
        self.ask(|reply| Input::TendFriendships {
            account,
            name,
            reply,
        })
        .await
    }

    /// Removes `person`, verified or to be verified again, for good, and ends the account's
    /// friendship with them. Every device of the account stops reading
    /// their document, and serves it for a while so that they learn of the
    /// end.
    ///
    /// # Errors
    /// [`VerbError::Friendship`]; [`VerbError::Unsealable`] if `account`
    /// isn't the account named; or as [`Self::write_fleet`]: the end may
    /// have been written, so ask again.
    pub async fn end_friendship(
        &self,
        person: PersonId,
        account: Arc<AccountKeys>,
    ) -> Result<PersonEnded, VerbError> {
        self.ask(|reply| Input::EndFriendship {
            person,
            account,
            reply,
        })
        .await
    }

    /// The bound node, binding it if need be, whether or not the device is
    /// enrolled: for what runs on its endpoint beside the documents
    /// (pairing), and for its ids. Only those: leaving, dropping or writing
    /// a document through it goes behind the core's back, so a binding
    /// hands a client a narrower view of it. Ask again after the node is lost or
    /// rebound; anything opened on an older node is gone with it.
    ///
    /// # Errors
    /// [`VerbError::NodeUnavailable`] or [`VerbError::ShutDown`].
    pub async fn node(&self) -> Result<Arc<B::Transport>, VerbError> {
        self.ask(|reply| Input::Node { reply }).await
    }

    /// Creates a document for `vault` and starts syncing it; the client
    /// records the id it returns in its registry. A document this device
    /// created publishes at once. A vault that opens without a keyfile is
    /// refused ([`VerbError::KeyfileRequired`]), as it is by [`Self::join`]
    /// and [`Self::share_ticket`]. It returns once the core has written its
    /// own record of the document, as [`Self::join`] does. With an account
    /// named, a vault is synced only to be indexed, so nothing is made
    /// while the account's latest read indexes the most vaults it may
    /// ([`VerbError::AccountFull`] with [`AccountFull::Vaults`]), nor
    /// before its first read ([`VerbError::FleetUnread`]: ask again): the
    /// vault stays as it is, unsynced. Ask first
    /// ([`AccountStatus::room_for_vault`]). Two devices adding at once, or
    /// a read that missed some of the index, can let one more past this,
    /// so indexing checks again ([`Self::index_vault`]).
    ///
    /// # Errors
    /// [`VerbError`].
    pub async fn create_doc(&self, vault: VaultId) -> Result<DocId, VerbError> {
        self.ask(|reply| Input::Create { vault, reply }).await
    }

    /// Joins the document a ticket describes for `vault`; the client records
    /// the id it returns. Nothing is published to a joined document until a
    /// copy from another device has merged. It returns once the core has
    /// written its own record of the document, so a client killed before it
    /// recorded the id finds it with [`Self::doc_of`]; should that write
    /// fail, it still returns the id, and the node's status says so
    /// ([`crate::NodeProblem::StateFileUnwritable`]) until a retry lands.
    ///
    /// # Errors
    /// [`VerbError`].
    pub async fn join(&self, vault: VaultId, ticket: String) -> Result<DocId, VerbError> {
        self.ask(|reply| Input::Join {
            vault,
            ticket,
            reply,
        })
        .await
    }

    /// A ticket for `vault`'s document, for pairing another device. None is
    /// given for a document this device publishes nothing to: one the
    /// account has moved the vault off ([`VerbError::MovedOn`]), one whose
    /// id in the account a complete read doesn't index at all
    /// ([`VerbError::NotInFleet`]: a move wrote it off), or one it can't
    /// yet tell it hasn't ([`VerbError::FleetUnread`]). Nor is one given
    /// until the key provider says the vault has a keyfile
    /// ([`VerbError::KeyfileRequired`] if it has none,
    /// [`VerbError::KeyUnavailable`] or [`VerbError::KeyFactorsUnusable`]
    /// while that can't be told).
    ///
    /// # Errors
    /// [`VerbError`].
    pub async fn share_ticket(&self, vault: VaultId) -> Result<String, VerbError> {
        self.ask(|reply| Input::Share { vault, reply }).await
    }

    /// Removes `vault` from sync for good: its document is deleted, with its
    /// capability, peers and this device's entries, and the core's records
    /// for it go. The removal is written down before it starts, so one cut
    /// short by a crash finishes at the next start.
    ///
    /// # Errors
    /// [`VerbError`].
    pub async fn remove(&self, vault: VaultId) -> Result<Removal, VerbError> {
        self.ask(|reply| Input::Remove { vault, reply }).await
    }

    /// Lets `vault` go from this device, telling the account first: writes
    /// this device's switch-off of itself (a switch intent,
    /// [`crate::switch`]), and then its
    /// released holding of the vault's
    /// current epoch (the one the account's latest fleet read signs on the
    /// vault's document) to the fleet document, waits until another current device says its store
    /// holds that very entry whole (the core asks each of them, and keeps
    /// asking those it can't reach) and then for a read of the fleet
    /// document that began after that and missed nothing (an entry whose
    /// writer nobody can reach holds it up), and only then
    /// removes the vault as [`Self::remove`] does. On any error nothing was
    /// removed, so go on syncing it.
    ///
    /// Once it returns `Ok`, never delete the vault's copy: another device
    /// says it holds the release, not that its vault file still has this
    /// copy's entries. Look at [`Self::account_status`]'s read again, since
    /// another device may have let its own copy go at the same moment:
    ///
    /// - **Another device still has a copy:** keep this one out of sync but
    ///   recoverable as a file until the user discards it
    ///   ([`crate::switch`]).
    /// - **None does:** this is the only copy. Leave it where it is, keep its
    ///   keyfile with it and tell the user: the core has already removed the
    ///   vault, so it syncs nowhere, and the account reads this device as
    ///   having let it go. Adding it back syncs it again.
    ///
    /// Of two devices that let go at once, each answering the other, the
    /// read of at least one shows the other's release, so a copy stays in
    /// place. Where a third device answered either, or more than two let go
    /// at once, that rests on the releases having been passed on by then;
    /// the files set aside don't.
    ///
    /// Each call writes the release afresh, so a call after
    /// [`VerbError::ReleaseUnseen`] waits for a device to hold its own
    /// write. A device that holds the release serves it to the others, so
    /// other devices learn it even once this one is gone.
    ///
    /// While it waits, [`Self::write_fleet`] refuses a holding of the vault,
    /// which would take the release's place; once it returns `Ok`, write no
    /// holding of the vault again. A caller that stops waiting (its future
    /// dropped) cancels the removal, not the release, unless the removal
    /// had already begun: the vault then keeps syncing, so check its status
    /// and write a fresh holding to say this device still has it.
    /// The same goes after an error once the release may have been written
    /// ([`VerbError::ReleaseUnseen`], [`VerbError::Superseded`], or a
    /// transport timeout on the write, which may still land). The
    /// switch-off stands in every such case until this device next takes
    /// its part ([`Self::take_part`]), which switches it on again here;
    /// nothing acts on it meanwhile ([`Self::switched_off`] lists only
    /// switch-offs another device wrote). Once it's let go, adding it back
    /// here starts with this device's switch-on ([`Self::write_switch`]).
    ///
    /// # Errors
    /// [`VerbError::NoAccount`], [`VerbError::NotEnrolled`],
    /// [`VerbError::NoDoc`], [`VerbError::FleetUnread`],
    /// [`VerbError::NotInFleet`], [`VerbError::MovedOn`],
    /// [`VerbError::NoOtherDevice`], [`VerbError::TooManyRemovals`],
    /// [`VerbError::ReleaseInFlight`], [`VerbError::ReleaseUnseen`],
    /// [`VerbError::MoveInFlight`] as for [`Self::write_fleet`], [`VerbError::Superseded`] (the vault was removed or moved to another
    /// document meanwhile, or another account was named),
    /// [`VerbError::NodeUnavailable`] (the node was suspended meanwhile), or
    /// the fleet write's.
    pub async fn release_and_remove(&self, vault: VaultId) -> Result<Removal, VerbError> {
        self.ask(|reply| Input::Release {
            vault,
            asked: ReleaseAsked::Here,
            reply,
        })
        .await
    }

    /// Lets `vault` go from this device as [`Self::release_and_remove`]
    /// does, but only while another device holds `present_head` (the content
    /// hash of this device's present copy): for a client that tells the user
    /// the vault stays on their other devices. Such a device must say so by
    /// the account's latest complete fleet read, only such a device is asked
    /// to hold the release, and one that answered must say so still by the
    /// read begun after it did. A device that never held the vault can't
    /// answer for one that does.
    ///
    /// It is that device's word as far as it has reached this one: it may
    /// have let its own copy go since, or already, with its word of that
    /// still on its way, which nothing here can tell. So the client still
    /// keeps this copy as after [`Self::release_and_remove`]. And it is of
    /// `present_head` alone: don't change the vault while this waits.
    ///
    /// # Errors
    /// [`VerbError::SwitchOff`] with
    /// [`SwitchOffRefused::NotUpToDateElsewhere`] (nothing was written),
    /// else as for [`Self::release_and_remove`];
    /// [`VerbError::ReleaseUnseen`] also if no device that answered vouches
    /// for the copy any more.
    pub async fn release_if_held_elsewhere(
        &self,
        vault: VaultId,
        present_head: HeadHash,
    ) -> Result<Removal, VerbError> {
        self.ask(|reply| Input::Release {
            vault,
            asked: ReleaseAsked::HereIfHeldElsewhere { present_head },
            reply,
        })
        .await
    }

    /// Lets `vault` go from this device as another device asked, by the
    /// switch intent for this device that [`Self::switched_off`] listed it
    /// for ([`crate::switch`]): as [`Self::release_and_remove`], but
    /// writing no intent of its own, and only once another current device,
    /// the intent's writer or not, and not switched off itself, says it holds
    /// `present_head` (the content hash of this device's present copy) by
    /// the account's latest complete fleet read; only such a device is
    /// asked to hold the release. All of that is judged again, of a device
    /// that answered, by the read begun after one did. It may have let its
    /// own copy go since that read, so the copy is kept recoverable below.
    /// After [`VerbError::ReleaseUnseen`] (no such device answered in time,
    /// or by that read none that did vouches for the copy any more or the
    /// vault is switched on here again) the released holding stands and
    /// [`Self::switched_off`] leaves the vault out until this device takes
    /// its part again; don't ask again on every read meanwhile. Once it returns `Ok`, keep
    /// the vault's copy out of sync but recoverable as a file until the
    /// user discards it ([`crate::switch`]); the core asks no more of it.
    ///
    /// # Errors
    /// [`VerbError::SwitchOff`] ([`SwitchOffRefused::NotSwitchedOff`],
    /// [`SwitchOffRefused::NotUpToDateElsewhere`]: keep syncing and ask
    /// again after a later read), else as for [`Self::release_and_remove`].
    pub async fn release_switched_off(
        &self,
        vault: VaultId,
        present_head: HeadHash,
    ) -> Result<Removal, VerbError> {
        self.ask(|reply| Input::Release {
            vault,
            asked: ReleaseAsked::SwitchedOff { present_head },
            reply,
        })
        .await
    }

    /// The vaults the client's list syncs that are switched off for this
    /// device by the latest switch intent for it, written by another
    /// device, from the latest complete read, and not yet let go
    /// ([`crate::switch`]). Ask at each unlock
    /// and after each read; give each to [`Self::release_switched_off`].
    ///
    /// # Errors
    /// [`VerbError::FleetUnread`] (ask again), [`VerbError::MoveInFlight`],
    /// [`VerbError::NoAccount`], [`VerbError::NotEnrolled`] (also if this
    /// device isn't a current device), [`VerbError::NodeUnavailable`] (ask
    /// again).
    pub async fn switched_off(&self) -> Result<Vec<VaultId>, VerbError> {
        self.ask(|reply| Input::SwitchedOff { reply }).await
    }

    /// Writes `switch`: whether a current device (this one or another)
    /// should sync a vault the account indexes, by its id in the account
    /// ([`crate::switch`]). Any current device may write it, holding the
    /// vault or not; the latest wins. On, it seals nothing: it brings back
    /// a seal already standing at the vault's current epoch, and is refused
    /// where none stands (a re-key since the device let the vault go): a
    /// device holding the vault then switches it on with [`Self::switch_on`],
    /// which writes the switch-on itself. Off, it is refused where it would
    /// leave no device holding the vault, counting switch-offs already
    /// written as carried out.
    ///
    /// When the user adds a vault back on this device, or switches it on
    /// here, write it on for this device first. That matters where a
    /// switch-off another device wrote is the latest (written after this
    /// device let the vault go, ahead of it by clock, or this device's own
    /// carried by a removal another device ran, which makes that device its
    /// writer): taking part can't
    /// tell an add-back from a routine unlock, and leaves such a switch-off
    /// standing, so the vault would be let go again. The switch-on is latest
    /// only by its writer's clock (KNOWN-SECURITY-LIMITATIONS.md §5).
    ///
    /// # Errors
    /// [`VerbError::SwitchIntent`] with the reason
    /// ([`SwitchIntentRefused::NotMember`]: switch it on with
    /// [`Self::switch_on`] from a device holding it;
    /// [`SwitchIntentRefused::WouldLeaveNoHolder`];
    /// [`SwitchIntentRefused::ThisDevice`]: let the vault go here with
    /// [`Self::release_and_remove`]), [`VerbError::ReleaseInFlight`] (on, for
    /// this device while it lets the vault go), [`VerbError::FleetUnread`]
    /// (ask again), [`VerbError::MoveInFlight`], [`VerbError::NoAccount`],
    /// [`VerbError::NotEnrolled`], [`VerbError::NodeUnavailable`], or the
    /// write's.
    pub async fn write_switch(&self, switch: SwitchIntent) -> Result<(), VerbError> {
        self.ask(|reply| Input::WriteSwitch { switch, reply }).await
    }

    /// Removes the device `request.removed` from the account: moves the
    /// account to a new fleet document under a new key that the removed
    /// device is never given, re-keying the vaults given and writing off
    /// the ones the user confirmed ([`crate::succession`]). Planned from the
    /// latest read of the fleet document at the epoch this device accepted
    /// that missed nothing but the removed device's own entries, so it is
    /// refused while the read missed any other, or newer ones than it read
    /// have reached this device ([`VerbError::FleetUnread`]), or it is out
    /// of step.
    ///
    /// On `Ok` the removal is done: the old document names the successor
    /// and the tombstone, and every remaining device follows when it next
    /// reads it, locked or not. Name the move ([`Self::set_account`]), and
    /// once that returns `Ok` store its key and document in place of the old
    /// ones; the account's status carries the same move until it is named.
    /// On an error nothing has changed for the client; asking again to
    /// remove the same device with the same vaults, after an error once the
    /// new document was written, writes the same old document's records
    /// again rather than making another, unless newer records have
    /// overtaken it ([`VerbError::FleetUnread`]): then the next is planned
    /// afresh. A removal cut short is held in
    /// memory only: after a restart, asking again plans another new
    /// document (the first stays closed in the store), unless the old
    /// document already names the first, which this device then follows.
    ///
    /// # Errors
    /// [`RemoveDeviceError::Refused`] with the plan's reason (this call
    /// wrote nothing to the old document); [`RemoveDeviceError::Verb`] with
    /// [`VerbError::NoAccount`], [`VerbError::NotEnrolled`],
    /// [`VerbError::FleetUnread`] (before a complete read, though it may
    /// miss the removed device's entries, or one holding this device's
    /// latest fleet write: ask again),
    /// [`VerbError::MoveInFlight`] (a removal runs, or a move waits to be
    /// named), [`VerbError::Superseded`]
    /// (another account was named meanwhile),
    /// [`VerbError::NodeUnavailable`], the key provider's
    /// [`VerbError::KeyUnavailable`] (ask again) or
    /// [`VerbError::KeyFactorsUnusable`] for what a re-keyed vault opens with
    /// here (its keyfile proves the move, and its password goes with it, so
    /// one the user has shut is opened first, and its password found to be
    /// the account's: [`RemoveDeviceError::PasswordDiffers`]), [`VerbError::KeyfileRequired`] if that
    /// vault opens without one, or a write's.
    pub async fn remove_device(
        &self,
        request: RemoveDevice,
    ) -> Result<FleetMove, RemoveDeviceError> {
        self.run_move(Asked::Remove(request)).await
    }

    /// Lost or Stolen: removes every device but the ones the user chose to
    /// remain (this one remains whether named or not) and replaces the
    /// account's identity and encryption keys with `request.new_account`,
    /// signed as `request.by` says: by the recovery key from the code the
    /// user typed or, without it, by the identity key being replaced, moving
    /// the account to a new fleet document the new identity anchors. Run as
    /// [`Self::remove_device`] is, but from a read that need only have
    /// missed nothing of the devices that remain (anything else may go
    /// unfetched or unlisted), and this device names itself by the
    /// enrolment it stored when it paired. See
    /// `keys_account::fleet::plan_lost_or_stolen` for who may remain and
    /// what each authority reaches.
    ///
    /// With [`crate::KeysReplacedBy::NewCode`] it changes the account's recovery
    /// code too (`keys_account::fleet::plan_recovery_change`): the move also
    /// carries the new recovery key, to name and store with the rest, and
    /// the new code's backup key, and everyone the account verified is left
    /// out, to be verified again.
    ///
    /// This device re-keys the vaults of `request.rekeyed` it syncs, by
    /// their id in the account, on the document the account indexes them at
    /// or (past an epoch no remaining device holds) one below it, since it
    /// proves each move with that document's write secret. Every other vault
    /// is left out of the account's new document: each device stops syncing
    /// it as it follows, and the user can put it back from one that holds it
    /// ([`Self::rekey_vault`]). Show which those are first
    /// (`keys_account::fleet::vaults_left_out`), while the user can still
    /// switch one on here, or run this from a device that holds it.
    ///
    /// On `Ok` the move carries the new identity: name it
    /// ([`Self::set_account`] with the new identity, the move's key and
    /// document), then store it and the new account keys in place of the
    /// old. On an error nothing has changed for the client: within this
    /// run, asking again for the same replacement (the same new keys,
    /// devices kept, authority and vaults) finishes it once its new
    /// document was written, and asking for any other is refused
    /// ([`VerbError::MoveInFlight`]). A replacement cut short is held in
    /// memory only: after a restart, asking again plans another new
    /// document (the first stays closed in the store), unless the old
    /// document already names the first, which this device then follows (a
    /// new recovery code the old one didn't sign, once its user says yes
    /// here too: [`Self::follow_new_recovery_code`]); the old identity key's
    /// tombstones are then never written to the old document.
    ///
    /// # Errors
    /// As [`Self::remove_device`] (with [`VerbError::FleetUnread`] until
    /// the read missed nothing of the devices that remain: a read under way
    /// while one of them writes can miss its newest entry, so ask again
    /// after a moment, as the next read takes it), but never for a vault;
    /// [`VerbError::NotEnrolled`] if
    /// `request.my_enrolment` isn't this device's, and
    /// [`keys_account::fleet::RemovalRefused::NotTheAccount`] if
    /// `request.account` isn't the account as named (a device that followed
    /// a replacement but hasn't stored the new keys yet).
    pub async fn lost_or_stolen(
        &self,
        request: LostOrStolen,
    ) -> Result<FleetMove, RemoveDeviceError> {
        self.run_move(Asked::LostOrStolen(Box::new(request))).await
    }

    /// The user's `yes` on this device to a new recovery code the old one
    /// didn't sign, the one [`crate::AccountStatus::new_recovery_code`] asked
    /// about when they answered, and no other: this device
    /// then follows it as it does any move, which
    /// [`crate::AccountStatus::moved`] reports. A user-present act. The yes
    /// is kept until the process ends, and asked for again after that.
    ///
    /// Returning `Ok` is not having followed: that waits for a read that
    /// missed nothing and for a device that has the new document open, which
    /// the one that made the change has only once it named the move. Another
    /// replacement of the account's keys may still outrank the change.
    ///
    /// # Errors
    /// [`RemovalRefused::MovedOn`](keys_account::fleet::RemovalRefused::MovedOn)
    /// if no change that waits here and keeps this device is the one `yes` is
    /// to (read the status again); [`VerbError::FleetUnread`] before the account's first read (ask
    /// again); [`VerbError::NodeUnavailable`], [`VerbError::NoAccount`],
    /// [`VerbError::NotEnrolled`] or [`VerbError::ShutDown`].
    pub async fn follow_new_recovery_code(
        &self,
        yes: RecoveryChangeId,
    ) -> Result<(), RemoveDeviceError> {
        let (reply, answer) = oneshot::channel();
        self.inputs
            .send(Input::FollowNewRecoveryCode { yes, reply })
            .map_err(|_| VerbError::ShutDown)?;
        answer.await.unwrap_or(Err(VerbError::ShutDown.into()))
    }

    async fn run_move(&self, request: Asked) -> Result<FleetMove, RemoveDeviceError> {
        let (reply, answer) = oneshot::channel();
        self.inputs
            .send(Input::Move {
                request: Box::new(request),
                reply,
            })
            .map_err(|_| VerbError::ShutDown)?;
        answer.await.unwrap_or(Err(VerbError::ShutDown.into()))
    }

    /// Puts the vault into the account's vault index ([`crate::index`]):
    /// the account signs its first epoch on the document the client's list
    /// syncs it on, and this device seals itself the vault's secrets (the
    /// document's write ticket, and the key of the keyfile the vault opens
    /// with, from the key provider), and writes the vault's password, sealed
    /// for its members, and its holding, under the id in the account the list names the vault by
    /// ([`IndexOutcome::Indexed`]). Where the list names none, nothing is
    /// written: it returns the id to name ([`IndexOutcome::ToName`]), the
    /// index's for the vault's document if it has one, else one this device
    /// hands out and remembers as the id the vault may be indexed under.
    /// Keep it beside the vault, name it in the list
    /// ([`VaultSyncWanted::fleet_vault`]), and index again.
    ///
    /// On an error other than a refusal, ask again: indexing again finishes
    /// what was written.
    ///
    /// # Errors
    /// [`IndexVaultError::Refused`] with the reason (nothing written);
    /// [`IndexVaultError::NotHandedOut`] for a vault named by an id the
    /// account doesn't index and this device didn't hand out (it left the
    /// account: nothing written, and asking again is refused the same way);
    /// [`IndexVaultError::Verb`] with [`VerbError::KeyfileRequired`] for a
    /// vault that opens without a keyfile, [`VerbError::KeyUnavailable`] if
    /// the key provider can't give its keyfile or password now (ask again),
    /// [`VerbError::KeyFactorsUnusable`] if it has no key for the vault or
    /// can't read its keyfile, [`VerbError::NoDoc`] unless the list
    /// syncs the vault on a document the core holds it on,
    /// [`VerbError::FleetUnread`] before a complete read holding this
    /// device's latest fleet write (ask again), [`VerbError::MoveInFlight`],
    /// [`VerbError::NoAccount`], [`VerbError::NotEnrolled`],
    /// [`VerbError::Superseded`] (the vault moved meanwhile),
    /// [`VerbError::NodeUnavailable`], [`VerbError::Unsealable`],
    /// [`VerbError::StateUnwritable`] if the state file can't hold an id
    /// handed out (nothing is given), or a write's.
    pub async fn index_vault(&self, request: IndexVault) -> Result<IndexOutcome, IndexVaultError> {
        let (reply, answer) = oneshot::channel();
        self.inputs
            .send(Input::IndexVault {
                request: Box::new(request),
                reply,
            })
            .map_err(|_| VerbError::ShutDown)?;
        answer.await.unwrap_or(Err(VerbError::ShutDown.into()))
    }

    /// This device takes its part in each indexed vault it holds
    /// ([`crate::index`]): for each vault the client's list syncs, by its
    /// id in the account, that the account indexes on the document the list
    /// syncs it on, it seals itself the vault's secrets
    /// at the current epoch, unless it already has, and writes its holding
    /// (what its holding there already claims, with what it has now
    /// added), unless that says the same already; and where the latest
    /// switch intent for this device is its own switch-off, its switch-on
    /// of itself ([`crate::switch`]); a switch-off another device wrote it
    /// leaves standing, so a client adding a vault back writes this
    /// device's switch-on first ([`Self::write_switch`]). Each vault goes
    /// on its own. A vault the list names by no id takes no part: it comes back
    /// with the id the account indexes it by ([`TakenPart::to_name`]), to
    /// name in the list before calling this again. Returns each vault that
    /// took part with its id ([`TakenPart::indexed`]), and the rest by why
    /// ([`TakenPart::later`]: ask again; [`TakenPart::not_switched_on`]: a
    /// member's to switch on; [`TakenPart::unusable`] and
    /// [`TakenPart::keyfile_changed`]: the user's to see to). Left out of
    /// every list: a vault the account doesn't index there (or not by the
    /// id the list names), one this device is letting go, and one that
    /// moved meanwhile; a client keeping an id for such a vault offers to
    /// index it again. Call it once the app is unlocked: at each unlock,
    /// and after naming a move. In between, the core keeps the holding in
    /// step with the copies the vault file comes to hold, by itself.
    ///
    /// # Errors
    /// [`VerbError::FleetUnread`] (ask again), [`VerbError::MoveInFlight`],
    /// [`VerbError::NoAccount`], [`VerbError::NotEnrolled`] (also if this
    /// device isn't a current device), [`VerbError::NodeUnavailable`],
    /// [`VerbError::Unsealable`] (sealing failed other than for one vault's
    /// ticket), or a write's.
    pub async fn take_part(&self, request: TakePart) -> Result<TakenPart, VerbError> {
        self.ask(|reply| Input::TakePart {
            request: Box::new(request),
            reply,
        })
        .await
    }

    /// What the user can vouch for of `vault`'s move
    /// ([`crate::rekey`]), from the latest complete read, once
    /// [`Self::rekeyed_factors`] is refused [`RekeyRefused::MoveUnproven`].
    ///
    /// # Errors
    /// [`VerbError::Rekey`] ([`RekeyRefused::NotMovedOn`];
    /// [`RekeyRefused::NotSealedHere`] if no other current device sealed it
    /// to this one: there is nobody to vouch for, so don't ask), else as for
    /// [`Self::rekeyed_factors`].
    pub async fn rekey_offer(
        &self,
        vault: VaultId,
        vault_key: Arc<DeviceVaultKey>,
    ) -> Result<RekeyOffer, VerbError> {
        self.ask(|reply| Input::RekeyOffer {
            vault,
            vault_key,
            reply,
        })
        .await
    }

    /// The key of the new keyfile a re-key of `request.vault` sealed to
    /// this device, and the vault's password there ([`crate::rekey`]), from
    /// the latest complete read. The key is itself a keyfile the vault opens
    /// with: keep aside what this device's copy opens with, change the copy to
    /// the new factors (keeping its password where none is given) and give
    /// them to the key provider, then [`Self::take_up_rekey`]. Ask once
    /// [`crate::PublishStatus::MovedOn`] says the account moved the vault,
    /// giving the keyfile kept aside from then on
    /// ([`RekeyedVault::previous_keyfile`]).
    ///
    /// # Errors
    /// [`VerbError::Rekey`] ([`RekeyRefused::NotMovedOn`],
    /// [`RekeyRefused::MoveUnproven`], [`RekeyRefused::NotSealedHere`]; on
    /// the user's word, [`RekeyRefused::OfferChanged`],
    /// [`RekeyRefused::CodeDiffers`], [`RekeyRefused::PasswordNeeded`] and
    /// [`RekeyRefused::PasswordWrong`]), on the user's word also
    /// [`VerbError::PairingInFlight`] (a document is still being joined or
    /// created for the vault: ask again once it has been),
    /// [`VerbError::FleetUnread`] (ask
    /// again), [`VerbError::MoveInFlight`], [`VerbError::NoAccount`],
    /// [`VerbError::NotEnrolled`] (also if this device isn't a current
    /// device), [`VerbError::NodeUnavailable`], and the key provider's
    /// [`VerbError::KeyUnavailable`] (ask again) or
    /// [`VerbError::KeyFactorsUnusable`] for what the vault opens with here:
    /// one the user has shut must be opened first.
    pub async fn rekeyed_factors(&self, request: RekeyedVault) -> Result<SealedFactors, VerbError> {
        self.ask(|reply| Input::SealedFactors {
            request: Box::new(request.into()),
            reply,
        })
        .await
    }

    /// Takes up a re-key of `request.vault` ([`crate::rekey`]): once the
    /// key provider gives the factors [`Self::rekeyed_factors`] gives, joins the
    /// vault's new document with the ticket sealed to this device there and
    /// switches the vault to it, letting go of the old one. The client
    /// records the document it returns, as for [`Self::join`], then calls
    /// [`Self::take_part`]. Asked again after the vault switched, it is
    /// refused [`RekeyRefused::NotMovedOn`]: there is nothing left to take
    /// up. As for [`Self::join`], a client that lost the document it
    /// returns finds it with [`Self::doc_of`]. Until this returns, keep the
    /// old keyfile and password aside: the move is proven from them again
    /// here, and so is any later one.
    ///
    /// A join that fails leaves the vault where it was. Start again from
    /// [`Self::rekeyed_factors`], not only when the vault's status changes:
    /// the read may have shown an older re-key, whose document the other
    /// members have left, and a newer one is the same
    /// [`crate::PublishStatus::MovedOn`].
    ///
    /// # Errors
    /// [`VerbError::Rekey`] (as for [`Self::rekeyed_factors`], and
    /// [`RekeyRefused::KeyfileNotRekeyed`] while the key provider gives
    /// another key or none, [`RekeyRefused::PasswordNotRekeyed`] while it
    /// gives another password), [`VerbError::KeyUnavailable`] (ask again),
    /// [`VerbError::KeyFactorsUnusable`], [`VerbError::FleetUnread`] (ask
    /// again), [`VerbError::MoveInFlight`], [`VerbError::NoAccount`],
    /// [`VerbError::NotEnrolled`], [`VerbError::NodeUnavailable`],
    /// [`VerbError::PairingInFlight`], or a join's.
    pub async fn take_up_rekey(&self, request: RekeyedVault) -> Result<DocId, VerbError> {
        self.ask(|reply| Input::TakeUp {
            request: Box::new(request.into()),
            reply,
        })
        .await
    }

    /// Re-keys `request.vault` on its own ([`crate::rekey`]): makes the
    /// vault a new document, seals its ticket and the key of a keyfile minted
    /// for this to each of `request.members`, and moves the vault there. A device not among them keeps the copy it has
    /// and gets nothing newer; it stays in the account. Every member, this
    /// device included, then takes the re-key up once its status says
    /// [`crate::PublishStatus::MovedOn`] ([`Self::rekeyed_factors`],
    /// [`Self::take_up_rekey`], [`Self::take_part`]).
    ///
    /// Name each member by its device id as the client knows it from outside
    /// the fleet: the rule, "Whom to seal to", is in
    /// KNOWN-SECURITY-LIMITATIONS.md §5.
    ///
    /// A member that doesn't sync the vault yet finds it switched on for it
    /// instead ([`Self::switched_on`]).
    ///
    /// With `request.vault_is` [`crate::RekeyedVaultIs::LeftOut`], it puts a
    /// vault the account doesn't index back into it, under the id the list
    /// names it by, moved from the document this device still syncs it on
    /// ([`crate::PublishStatus::NotIndexed`]). A member that holds it there
    /// takes it up as any re-key; one still on a document the vault left
    /// earlier takes it up on the user's word ([`Self::rekey_offer`]). Refused
    /// `Full` where the account has the most vaults it may, and
    /// `AlreadyIndexed` once another device's has reached this one, which is
    /// then taken up; of two made before that, the account keeps one, and the
    /// device that made the other takes it up on the user's word. Ask the user
    /// first.
    ///
    /// Asked again after a failure, for the same members or others, it
    /// re-keys the vault if the first ask hadn't moved it, and is refused
    /// `NotIndexedHere` (`AlreadyIndexed`, putting one back) if it had: the
    /// re-key is then taken up. Do ask again,
    /// the app having stopped part-way included, if the vault hasn't moved
    /// on: until then a member that hadn't taken the vault's last re-key up
    /// may be refused it (`NotSealedHere`).
    ///
    /// # Errors
    /// [`RekeyVaultError::Refused`]
    /// ([`keys_account::fleet::VaultRekeyRefused`]: `NotIndexedHere` also
    /// where the list doesn't name the vault by its id on the document the
    /// account indexes it on, `KeyfileDiffers` also where the vault opens
    /// without a keyfile here); else [`RekeyVaultError::Verb`], as for
    /// [`Self::switch_on`], or a document's creation.
    pub async fn rekey_vault(&self, request: RekeyVault) -> Result<(), RekeyVaultError> {
        let (reply, answer) = oneshot::channel();
        self.inputs
            .send(Input::RekeyVault {
                request: Box::new(request),
                reply,
            })
            .map_err(|_| VerbError::ShutDown)?;
        answer.await.unwrap_or(Err(VerbError::ShutDown.into()))
    }

    /// Changes the master password of `request.vault` for every device that
    /// has it ([`crate::password`]). Only the account hears of it here: the
    /// client then changes the vault file and what the key provider gives, and
    /// calls [`Self::take_part`]. Keep the new password aside before calling
    /// this: from then on the other devices may already open the vault with
    /// it.
    ///
    /// The password the vault opens with here must be the account's current
    /// one. Where something that doesn't sync changed the file's password,
    /// passing that one on is this call with it as the new password.
    ///
    /// Following another device's change is this call too, with the password
    /// [`Self::current_password`] gave: it puts it in this device's own word.
    ///
    /// Asked again after an answer was lost, it writes nothing if the change
    /// landed. Two devices changing it at once each succeed, and
    /// [`Self::current_password`] tells the one whose change lost. A failure
    /// other than a refusal may have landed: ask again.
    ///
    /// # Errors
    /// [`PasswordError::Refused`]; else [`PasswordError::Verb`], as for
    /// [`Self::switch_on`] (`KeyUnavailable` for a vault that is shut).
    pub async fn change_password(&self, request: ChangePassword) -> Result<(), PasswordError> {
        let of = PasswordOf {
            vault: request.vault,
            vault_key: request.vault_key,
        };
        self.password(of, |reply| {
            PasswordAsked::Change(request.new_password, reply)
        })
        .await
    }

    /// The current password of `vault`, if it isn't the one the vault opens
    /// with here ([`crate::password`]), and the devices that have it. It
    /// writes nothing, and goes by the account's latest read, complete or not:
    /// ask at each unlock and after each change to the account's status. The
    /// key provider must give the
    /// password the vault opened with here until now, so a vault that is shut
    /// is told nothing.
    ///
    /// # Errors
    /// As for [`Self::change_password`].
    pub async fn current_password(
        &self,
        vault: VaultId,
        vault_key: Arc<DeviceVaultKey>,
    ) -> Result<CurrentPassword, PasswordError> {
        self.password(PasswordOf { vault, vault_key }, PasswordAsked::Current)
            .await
    }

    async fn password<T>(
        &self,
        of: PasswordOf,
        asked: impl FnOnce(oneshot::Sender<Result<T, PasswordError>>) -> PasswordAsked,
    ) -> Result<T, PasswordError> {
        let (reply, answer) = oneshot::channel();
        let asked = asked(reply);
        self.inputs
            .send(Input::Password { of, asked })
            .map_err(|_| VerbError::ShutDown)?;
        answer.await.unwrap_or(Err(VerbError::ShutDown.into()))
    }

    /// Switches `request.vault` on for `request.member`, another of the
    /// account's devices ([`crate::switch`]): this device seals it the
    /// vault's secrets at the vault's current epoch, the ticket of the
    /// document the list syncs the vault on (from the node) and the key of
    /// the keyfile the vault opens with (from the key provider), unless it
    /// sealed it them there already ([`SwitchedOn::AlreadySealed`]). The
    /// vault is one the client's list syncs by its id in the account, on the
    /// document the account indexes it on, and this device has taken its
    /// part in. Name the member by its device id as the client knows it from
    /// outside the fleet, never from anything the fleet says: the rule,
    /// "Whom to seal to", is in KNOWN-SECURITY-LIMITATIONS.md §5.
    ///
    /// # Errors
    /// [`SwitchOnError::Refused`] ([`keys_account::fleet::SwitchRefused`]:
    /// `NotCurrent`, `ThisDevice`, `MemberNotCurrent`,
    /// `NotIndexedHere` also where the list doesn't name the vault by its id
    /// on the document the account indexes it on, `NotMemberHere` until this
    /// device takes its part, `KeyfileDiffers` also where the vault opens
    /// without a keyfile here, `PasswordDiffers`, `Seal`); else [`SwitchOnError::Verb`]:
    /// [`VerbError::KeyUnavailable`] (ask again),
    /// [`VerbError::KeyFactorsUnusable`], [`VerbError::NoDoc`] unless the
    /// list syncs the vault on a document the core holds it on,
    /// [`VerbError::FleetUnread`] (ask again), [`VerbError::MoveInFlight`],
    /// [`VerbError::ReleaseInFlight`], [`VerbError::NoAccount`],
    /// [`VerbError::NotEnrolled`], [`VerbError::Superseded`] (the vault
    /// moved meanwhile), [`VerbError::NodeUnavailable`],
    /// [`VerbError::Unsealable`], or a write's.
    pub async fn switch_on(&self, request: SwitchOn) -> Result<SwitchedOn, SwitchOnError> {
        let (reply, answer) = oneshot::channel();
        self.inputs
            .send(Input::SwitchOn {
                request: Box::new(request),
                reply,
            })
            .map_err(|_| VerbError::ShutDown)?;
        answer.await.unwrap_or(Err(VerbError::ShutDown.into()))
    }

    /// The vaults switched on for this device that the client's list
    /// doesn't name by their id in the account, by that id, from the latest
    /// complete read ([`crate::switch`]): each whose current epoch has
    /// secrets some current device sealed to this device, unless this
    /// device let it go there. Ask at each unlock, as for
    /// [`Self::take_part`]; listing one opens nothing.
    ///
    /// # Errors
    /// [`VerbError::FleetUnread`] (ask again), [`VerbError::MoveInFlight`],
    /// [`VerbError::NoAccount`], [`VerbError::NotEnrolled`] (also if this
    /// device isn't a current device), [`VerbError::NodeUnavailable`] (ask
    /// again).
    pub async fn switched_on(&self) -> Result<Vec<FleetVaultId>, VerbError> {
        self.ask(|reply| Input::SwitchedOn { reply }).await
    }

    /// The key of the keyfile sealed to this device for `request.vault`, a
    /// vault switched on for it that the list names by its id in the
    /// account with no document yet, and the vault's password
    /// ([`crate::switch`]), from the latest complete read. The key is itself a
    /// keyfile the vault opens with: change this device's copy of the vault,
    /// if it has one, to both (keeping its password where none is given), and
    /// give them to the key provider, then [`Self::take_up_switch_on`].
    ///
    /// # Errors
    /// [`VerbError::TakeUp`] ([`TakeUpRefused::NotNamed`],
    /// [`TakeUpRefused::AlreadySynced`], [`TakeUpRefused::NotSwitchedOn`],
    /// [`TakeUpRefused::NotSealedHere`], and [`TakeUpRefused::PasswordNeeded`]
    /// or [`TakeUpRefused::PasswordWrong`] on a device that had the vault
    /// before),
    /// [`VerbError::FleetUnread`] (ask again), [`VerbError::MoveInFlight`],
    /// [`VerbError::NoAccount`], [`VerbError::NotEnrolled`] (also if this
    /// device isn't a current device), [`VerbError::NodeUnavailable`].
    pub async fn switched_on_factors(
        &self,
        request: SwitchedOnVault,
    ) -> Result<SealedFactors, VerbError> {
        self.ask(|reply| Input::SealedFactors {
            request: Box::new(request.into()),
            reply,
        })
        .await
    }

    /// Takes up `request.vault`, switched on for this device
    /// ([`crate::switch`]): once the key provider gives the factors
    /// [`Self::switched_on_factors`] gives, joins the vault's document with
    /// the ticket sealed to this device beside it. The client records the
    /// document it returns, as for [`Self::join`] (one it lost, it finds
    /// with [`Self::doc_of`]), then calls
    /// [`Self::take_part`]. Asked again once the vault syncs, it is refused
    /// [`TakeUpRefused::AlreadySynced`]: there is nothing left to take up.
    ///
    /// This works from the latest read, which can be newer than the status a
    /// client last saw. A client that takes a vault up unasked, going by who
    /// sealed it, checks that again once this returns, from a fresh status
    /// and for the document returned, before [`Self::take_part`]
    /// (KNOWN-SECURITY-LIMITATIONS.md §5).
    ///
    /// # Errors
    /// [`VerbError::TakeUp`] (as for [`Self::switched_on_factors`], and
    /// [`TakeUpRefused::KeyfileNotTaken`] while the key provider gives
    /// another key or none, [`TakeUpRefused::PasswordNotTaken`] while it gives
    /// another password), [`VerbError::KeyUnavailable`] (ask again),
    /// [`VerbError::KeyFactorsUnusable`], [`VerbError::FleetUnread`] (ask
    /// again), [`VerbError::MoveInFlight`], [`VerbError::NoAccount`],
    /// [`VerbError::NotEnrolled`], [`VerbError::NodeUnavailable`],
    /// [`VerbError::PairingInFlight`], or a join's.
    pub async fn take_up_switch_on(&self, request: SwitchedOnVault) -> Result<DocId, VerbError> {
        self.ask(|reply| Input::TakeUp {
            request: Box::new(request.into()),
            reply,
        })
        .await
    }

    /// Forgets the account on this device, which goes back to being a
    /// fresh one: unnames it, deletes the fleet documents it holds (the
    /// named one, the state file's and one being served; those earlier
    /// moves left behind stay closed in the store) and the core's record of
    /// them, and gives the node a new author and a new identity
    /// (stored through the identity store), binding it again, so the device
    /// can be added to an account again under ids no account has seen. The client deletes the account's keys
    /// and this device's sync keys itself; vault documents are its list's
    /// to remove. A move's new document waiting to be named is closed, not
    /// deleted: other devices may need this device's copy.
    ///
    /// Record that the device is leaving before calling, and call again at
    /// launch until it returns `Ok`: asking again finishes what is left, and
    /// a crash part way leaves the node under an author its enrolment
    /// doesn't bind.
    ///
    /// Drop the account's vault ids from the list too: a vault the list
    /// still names an id in the account for publishes nothing with no
    /// account named ([`crate::PublishStatus::AwaitingFleetRead`]).
    ///
    /// # Errors
    /// [`VerbError::MoveInFlight`] while a removal runs or a move is being
    /// followed; [`VerbError::NodeUnavailable`] if the node isn't running
    /// (or the new identity couldn't be stored),
    /// [`VerbError::StateUnwritable`], or the author's replacement failing.
    pub async fn forget_account(&self) -> Result<(), VerbError> {
        self.ask(|reply| Input::ForgetAccount { reply }).await
    }

    /// Vouches for `doc` as `vault`'s document on the client's word, as
    /// creating it does: this device may publish its copy before any
    /// peer's has merged. For a document the client handed in that no
    /// device has proved yet (one learned from elsewhere, or after the
    /// state file was set aside), pressed on one device per vault; the
    /// others prove it by merging that device's copy. `doc` is the document
    /// the user was shown, so the word can't land on another the vault has
    /// moved to since. It returns once the proof is in the state file, and
    /// lasts until the vault is removed or moves to another document. A
    /// vault that waits on [`crate::PublishStatus::AwaitingSwitchOnCopy`] is
    /// established too, though nothing has shown its document holds the
    /// vault: a client offers it there only as a last resort, saying so.
    ///
    /// # Errors
    /// [`VerbError::NoDoc`] unless the client's list syncs `vault` on `doc`
    /// and the core holds it there (not while it is being removed);
    /// [`VerbError::MovedOn`] and [`VerbError::FleetUnread`] while the vault
    /// waits for a copy and the account has moved it off `doc`, or can't yet
    /// say it hasn't: the wait may be for the next document;
    /// [`VerbError::StateUnwritable`] if the proof couldn't be written to
    /// the state file; [`VerbError::NodeUnavailable`] until the state file
    /// has been read (at start-up, or while it can't be).
    pub async fn establish(&self, vault: VaultId, doc: DocId) -> Result<(), VerbError> {
        self.ask(|reply| Input::Establish { vault, doc, reply })
            .await
    }

    /// `vault` unlocked: here is its engine.
    pub fn attach_engine(&self, vault: VaultId, engine: Arc<dyn VaultEngine>) {
        self.send(Input::Attach { vault, engine });
    }

    /// `vault` locked.
    pub fn detach_engine(&self, vault: VaultId) {
        self.send(Input::Detach { vault });
    }

    pub fn hint(&self, hint: SyncHint) {
        self.send(Input::Hint(hint));
    }

    /// Adopts the KDF settings of the copy `owner` wrote, the one hashing to
    /// `hash` that the vault's status offers in its `kdf_changes`: the copy
    /// merges, and the vault file at `vault_file` is saved under its KDF
    /// settings. Call it from inside the client's own file-write funnel,
    /// where a save would go, since it ends by writing the vault file; it
    /// does only local work (the copy is already here) and returns once the
    /// file is written.
    ///
    /// `save_temp_dir` is where the save writes its temporary file before
    /// renaming it over the vault file, so it must be on the same volume;
    /// `None` puts it beside the vault file. A caller that may write the
    /// vault file but not its folder must give one.
    ///
    /// A change that weakens the vault's settings
    /// ([`PeerKdfChange::weakens`](crate::PeerKdfChange::weakens)) wants a
    /// fresh authentication by the user, not just a tap; the client asks
    /// for it before calling this.
    ///
    /// # Errors
    /// [`VerbError::NoSuchKdfChange`], [`VerbError::VaultLocked`],
    /// [`VerbError::KeyUnavailable`], [`VerbError::NotRunning`],
    /// [`VerbError::AdoptRefused`] (the change is gone),
    /// [`VerbError::AdoptFailed`] (it stays waiting),
    /// [`VerbError::VaultBusy`] (nothing was tried) or
    /// [`VerbError::ShutDown`].
    pub async fn adopt_peer_kdf(
        &self,
        vault: VaultId,
        owner: DeviceId,
        hash: ContentHash,
        vault_file: std::path::PathBuf,
        save_temp_dir: Option<std::path::PathBuf>,
    ) -> Result<IngestOutcome, VerbError> {
        self.ask(|reply| Input::AdoptKdf {
            vault,
            owner,
            hash,
            save: Box::new(AdoptionSave {
                vault_file,
                temp_dir: save_temp_dir,
            }),
            reply,
        })
        .await
    }

    /// Declines the KDF settings of the copy `owner` wrote, the one hashing
    /// to `hash`. The answer is kept across restarts: no copy of that
    /// device's with the same settings is asked about again (each is
    /// refused, [`RefusalKind::KdfDeclined`]) until one of its copies
    /// merges some other way. Another account's device answers for its whole
    /// account: the same settings from any of its devices are refused, and
    /// after the third settings declined all but the vault's own are, until
    /// [`Self::ask_about_peer_kdf_again`].
    ///
    /// # Errors
    /// [`VerbError::NoSuchKdfChange`], [`VerbError::NotRunning`] or
    /// [`VerbError::ShutDown`].
    pub async fn decline_peer_kdf(
        &self,
        vault: VaultId,
        owner: DeviceId,
        hash: ContentHash,
    ) -> Result<(), VerbError> {
        self.ask(|reply| Input::DeclineKdf {
            vault,
            owner,
            hash,
            reply,
        })
        .await
    }

    /// Has the user asked again about the KDF settings of the account that
    /// lists `owner`, a device of another account, whatever they declined
    /// from it for `vault`: its copies refused for that
    /// ([`RefusalKind::KdfDeclined`]) are read again, and one of its devices'
    /// settings asked about. That takes merges from the account's budget, so
    /// where its copies have used that up, the question comes once a merge
    /// does ([`crate::config::DERIVE_REFILL`]). For a client to offer beside
    /// that problem. Does nothing for one of the account's own devices, or
    /// where nothing was declined.
    ///
    /// # Errors
    /// [`VerbError::NotRunning`] if the vault isn't syncing,
    /// [`VerbError::NoAccount`], [`VerbError::FleetUnread`] until the
    /// account's own devices are known, or [`VerbError::ShutDown`].
    pub async fn ask_about_peer_kdf_again(
        &self,
        vault: VaultId,
        owner: DeviceId,
    ) -> Result<(), VerbError> {
        self.ask(|reply| Input::AskAboutKdfAgain {
            vault,
            owner,
            reply,
        })
        .await
    }

    /// Documents in the store that no vault the client wants and no
    /// unfinished removal names. Ask only once the client's registry has
    /// loaded, and offer them to the user; nothing deletes them by itself.
    ///
    /// # Errors
    /// [`VerbError::MoveInFlight`] while the account moves to a new fleet
    /// document or a read names a successor (its new document may not be
    /// named yet; a removed device gets this until it forgets the account), [`VerbError::FleetUnread`] while an account is named and
    /// its fleet document hasn't been read in full (ask again), or another
    /// [`VerbError`].
    pub async fn orphaned_docs(&self) -> Result<Vec<DocId>, VerbError> {
        self.ask(|reply| Input::Orphans { reply }).await
    }

    /// The document the core keeps `vault` on, from its own record: where
    /// [`Self::create_doc`], [`Self::join`], [`Self::take_up_rekey`] or
    /// [`Self::take_up_switch_on`] put it, on disk before the verb returned
    /// (unless the state file couldn't be written, which the node's status
    /// says: [`crate::NodeProblem::StateFileUnwritable`]). `None` where the
    /// core keeps the vault on no document: it has no record of one (none
    /// yet, or its state file was missing or set aside as malformed), or
    /// it is letting the vault go.
    ///
    /// It waits until the core's state file is read, as the client's list
    /// does, then answers from the record as it stands once everything
    /// asked before it is handled; a create, join or take-up still in
    /// flight is in it only once its pairing has landed. A client asks at
    /// launch, before its first [`Self::set_desired`], for each vault it
    /// keeps: where the answer names a document other than the one the
    /// client recorded (it was killed before recording what such a verb
    /// returned), it records this one; `None` changes nothing. Asked only
    /// after a list naming another document, it would name that one, since
    /// a list that names a document moves the vault to it; so no list is
    /// sent while one of those verbs is in flight, and the next names what
    /// it returned. A client asks it too when a repeat of such a verb is
    /// refused as already done ([`crate::RekeyRefused::NotMovedOn`],
    /// [`crate::TakeUpRefused::AlreadySynced`]). Where the state file
    /// couldn't be written, the record on disk can be older than what the
    /// client recorded: a relaunch then answers the document a re-key moved
    /// the vault off, and the client takes the re-key up again.
    ///
    /// A document's full id is enough to ask a peer for the document: keep
    /// it out of logs.
    ///
    /// # Errors
    /// [`VerbError::ShutDown`].
    pub async fn doc_of(&self, vault: VaultId) -> Result<Option<DocId>, VerbError> {
        self.ask(|reply| Input::DocOf { vault, reply }).await
    }

    /// A first copy of `vault`, for a device that syncs its document with
    /// no copy of its own: a vault switched on for it
    /// ([`Self::take_up_switch_on`]) where it had none. Ask once the
    /// vault's status counts peers' copies waiting
    /// ([`crate::MergeStatus::PendingUnlock`]) while no engine is attached,
    /// and the key provider gives the vault's key factors (the password the
    /// user gave and the keyfile sealed to this device). The core fetches
    /// the copies a round found due from devices the roster still names,
    /// newest head first, checks each against
    /// the size and hash its signed head names, and hands back the first
    /// that `opener` says opens with those factors, with a count of the
    /// ones skipped before it and why ([`crate::first_copy`]). One call tries
    /// at most [`crate::Tunables::max_copies_per_round`] copies (each may
    /// cost a fetch and a key derivation), copies from devices whose copies
    /// an earlier call skipped coming last (whatever they publish since),
    /// so each call moves on through the devices offering one, and a new
    /// pass starts once every one has been skipped (so the copy kept may not
    /// be the newest: the rounds that follow merge any newer one); one runs
    /// at a time per vault. Ask again after
    /// [`FirstCopyRefused::NoneTaken`] only when the user does (the
    /// password typed again, say), never in a loop.
    ///
    /// The core writes no file: keep the copy as the vault's file, never
    /// over a file already there, then attach the engine as usual. That
    /// proves nothing yet: the next round merges the head the copy came
    /// from, which lets this device publish. Until it is kept, the copy is
    /// the vault's file as a peer wrote it: hold it as the vault file is
    /// held.
    ///
    /// # Errors
    /// [`VerbError::FirstCopy`]: [`FirstCopyRefused::HasCopy`] while an
    /// engine is attached, [`FirstCopyRefused::InFlight`] while another
    /// call runs, [`FirstCopyRefused::NoneOffered`] until a round
    /// finds a copy due (ask again after one),
    /// [`FirstCopyRefused::NoneTaken`] with what was skipped and why (a
    /// key the copies refuse is most likely a password typed wrong);
    /// [`VerbError::NotRunning`] unless the vault syncs;
    /// [`VerbError::KeyUnavailable`] (ask again);
    /// [`VerbError::KeyFactorsUnusable`] (the opener can't use them, so no
    /// copy is tried after the first);
    /// [`VerbError::NodeUnavailable`]; [`VerbError::Transport`]
    /// ([`crate::TransportError::NodeLost`]).
    pub async fn first_copy(
        &self,
        vault: VaultId,
        opener: Arc<dyn CopyOpener>,
    ) -> Result<FirstCopy, VerbError> {
        self.ask(|reply| Input::FirstCopy {
            vault,
            opener,
            reply,
        })
        .await
    }

    /// `vault`'s status. Cheap; never waits on the core.
    #[must_use]
    pub fn status(&self, vault: &VaultId) -> VaultSyncStatus {
        self.board.vault(vault)
    }

    /// The node's status. Cheap; never waits on the core.
    #[must_use]
    pub fn node_status(&self) -> NodeStatus {
        self.board.node()
    }

    /// Writes the state file, shuts the node down and stops the core,
    /// waiting at most the configured deadline for each of the two. Verbs
    /// do nothing afterwards.
    ///
    /// A node still binding is shut down too, but not waited for: a service
    /// started again at once on the same folders may find them still held.
    pub async fn shutdown(&self) {
        let (reply, done) = oneshot::channel();
        if self.inputs.send(Input::Shutdown { reply }).is_ok() {
            let _ = done.await;
        }
    }

    /// Names the other accounts that write `vault`, and their devices, whose
    /// copies are then read as well as the account's own: for tests, until
    /// something tells the core of them. Replaces what it was given before.
    /// Forgotten when the account named changes, when the vault is removed
    /// and at a restart.
    #[cfg(feature = "testing")]
    #[doc(hidden)]
    pub fn set_other_accounts_for_testing(
        &self,
        vault: VaultId,
        accounts: keys_account::OtherAccounts,
    ) {
        self.send(Input::SetOtherAccounts {
            vault,
            accounts: Arc::new(accounts),
        });
    }

    /// Makes the actor panic once, to prove it restarts.
    #[cfg(feature = "testing")]
    #[doc(hidden)]
    pub fn inject_panic_for_testing(&self) {
        self.send(Input::Panic);
    }
}
