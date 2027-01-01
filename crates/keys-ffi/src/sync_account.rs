//! The account across the FFI: the verbs on [`SyncService`] for the
//! account's fleet document, and [`SyncAccountNode`], the service's node as
//! pairing sees it.
//!
//! Once the client names its account ([`SyncService::set_account`]), the
//! core holds the fleet document, reads it whenever it changes and takes the
//! roster from each read; the client reads what it needs to show from
//! [`SyncService::account_status`]. A device not yet enrolled still runs its
//! node for the account, so it can create or join the fleet document and
//! pair on the same endpoint it will sync from.

use std::sync::Arc;

use keys_iroh_sync::{
    IrohNode, PairingAdvertisement, PairingDeviceKind, PairingInviteListener, PairingInviteRecord,
    PairingIssuedInvite, PairingKnockAnswer, PairingLink, PairingListener, PairingRole,
    PairingTarget, PairingTransportError, PairingTransportKind,
};
use keys_sync as ks;

use crate::account::{key32, signing_key};
use crate::fleet::{FleetKey, FleetReadResult, FleetRecordInput};
use crate::sync_service::{SyncIdKind, SyncService, SyncVerbError, doc_id};
use crate::sync_succession::SyncFleetMove;

/// The account this device belongs to.
#[derive(uniffi::Record)]
pub struct SyncAccount {
    /// The account identity public key.
    pub identity: Vec<u8>,
    /// The account's recovery public key, which can replace the identity
    /// key. Keep it beside the identity key, where it can be read while the
    /// app is locked, so a locked device still follows a replacement.
    pub recovery: Vec<u8>,
    /// The fleet key, which seals every record in the fleet document.
    pub fleet_key: Arc<FleetKey>,
    /// The fleet document.
    pub doc_id: Vec<u8>,
}

/// Where the fleet document is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SyncAccountPhase {
    /// No account has been named.
    NoAccount,
    /// The node is binding, or the document is opening.
    Opening,
    /// The document is open, and read whenever it changes.
    Open,
    /// The document isn't in this device's store: join it again.
    Missing,
    /// Opening the document failed; it is tried again on back-off.
    Waiting,
}

/// Something wrong with reading the fleet document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SyncAccountProblem {
    /// What this device kept doesn't open under the account as named: the
    /// wrong fleet key or identity. Nothing is read until it does.
    Mismatch,
    /// A writer holds more entries than a read takes from it, or the
    /// document more than a read lists, so some were skipped.
    TooManyEntries,
    /// Some entries couldn't be fetched; the read is tried again.
    Incomplete,
    /// The last read kept more than the state file holds, so what it kept
    /// lasts for this run only.
    KeptTooLarge,
}

/// What the client sees of the account.
#[derive(uniffi::Record)]
pub struct SyncAccountStatus {
    pub phase: SyncAccountPhase,
    /// The newest read: the account's devices, vaults, people and settings.
    /// What it kept is the core's to keep; the client needn't store it.
    pub read: Option<FleetReadResult>,
    pub problems: Vec<SyncAccountProblem>,
    /// When the document was last read in full, in milliseconds since the
    /// Unix epoch.
    pub last_read_ms: Option<u64>,
    /// The account moved to a new fleet document, by a removal run here or
    /// one this device followed: name it ([`SyncService::set_account`]),
    /// then, once that returns `Ok`, store its key and document in place of
    /// the old.
    pub moved: Option<SyncFleetMove>,
    /// The other current devices, by device id, that haven't followed the
    /// account's last move, as far as this device can tell. Another removal
    /// before they do can leave them behind: say so first, naming them, but
    /// never refuse it. `None` while this device can't tell (no read yet,
    /// or one that missed entries): say that instead.
    pub yet_to_follow: Option<Vec<Vec<u8>>>,
    /// The endpoint ids of the account's other devices, as this one last
    /// read them, that answer it but no longer keep the account's document
    /// it is on, while none does. The account may have moved on without this
    /// device, or removed it, or they may have forgotten the account, or not
    /// have read it in full since they started: it can't tell which. One
    /// device is enough to raise it while this one reaches no other, a
    /// removed one included, so it is no reason on its own to forget the
    /// account: say that those devices no longer keep these records, and to
    /// look at another of the account's devices, one the user has in hand.
    /// This device is left behind if that one no longer lists it. If that
    /// one names it in `yet_to_follow`, it may only be one move behind, and
    /// follows by itself: it is left behind only if this still stands after
    /// both have been on and online together for several minutes; if that
    /// one can't tell (`None`), wait. With no other device to look at,
    /// suggest nothing. Show the devices' names, which are their own word,
    /// as data within wording of your own. Empty proves nothing: the
    /// refusals have to go on in one run, without a suspension, and two
    /// devices left behind together, still syncing with each other, keep
    /// each other from being told.
    pub no_longer_served_by: Vec<Vec<u8>>,
    /// A new recovery code the old one didn't sign waits for this device's
    /// user: ask for the new code, and answer with
    /// [`SyncService::follow_new_recovery_code`]. Until this device has moved
    /// it publishes nothing to the vaults the account indexes; for a user who
    /// didn't change the code, the answer is Lost or Stolen
    /// ([`SyncService::lost_or_stolen`]), with the recovery code or without.
    /// `None` once the code is given, though the move may be yet to come, and
    /// while a move of this device's own is under way or cut short, making
    /// the change included.
    #[uniffi(default = None)]
    pub new_recovery_code: Option<SyncNewRecoveryCodeAsks>,
}

/// A new recovery code waiting for this device's user.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SyncNewRecoveryCodeAsks {
    /// Whether the change keeps this device. One that doesn't can't be
    /// followed from here, whatever is typed: add this device again from
    /// one that changed, or answer with Lost or Stolen.
    pub keeps_this_device: bool,
}

#[uniffi::export(async_runtime = "tokio")]
impl SyncService {
    /// Names the account this device belongs to (or, with `None`, says it
    /// has none). Call it at launch, again once this device's enrolment is
    /// stored, so its sync keys are read afresh, and again after joining a
    /// fleet document reported [`SyncAccountPhase::Missing`], which reopens
    /// it. It returns once the keys are read, or once reading them failed
    /// (they're read again on the next screen-unlock hint).
    ///
    /// It returns only once the core has written the naming down. Naming
    /// the move in [`SyncAccountStatus::moved`] takes it up: store the move
    /// only once that returns `Ok`. A move's document named while `moved`
    /// doesn't report it is named as a new account, accepting no epoch; if
    /// the move has a [`crate::SyncFleetMove::new_recovery`], this device
    /// also forgets its friendships, as for any other account. A move
    /// counts as named from this call, even if one that outranks it arrived
    /// just before: the device is then on the move named. So read the
    /// status, store what comes before naming, and name the move, with
    /// nothing slow in between.
    ///
    /// # Errors
    /// [`SyncVerbError::InvalidId`], [`SyncVerbError::DocInUse`] if the
    /// document is a vault's, [`SyncVerbError::StateUnwritable`] if the
    /// naming couldn't be written down (the account is named regardless:
    /// name it again), [`SyncVerbError::MoveInFlight`] if it is the document
    /// of a waiting move to a new recovery code, named as anything but that
    /// move (without its [`crate::SyncFleetMove::new_recovery`], say),
    /// [`SyncVerbError::ShutDown`].
    pub async fn set_account(&self, account: Option<SyncAccount>) -> Result<(), SyncVerbError> {
        let account = account
            .map(|account| {
                Ok::<_, SyncVerbError>(ks::AccountConfig {
                    identity: signing_key(&account.identity).map_err(|_| {
                        SyncVerbError::InvalidId {
                            kind: SyncIdKind::Account,
                        }
                    })?,
                    recovery: key32(&account.recovery).map_err(|_| SyncVerbError::InvalidId {
                        kind: SyncIdKind::Account,
                    })?,
                    fleet_key: account.fleet_key.shared(),
                    doc: doc_id(account.doc_id)?,
                })
            })
            .transpose()?;
        Ok(self.inner.set_account(account).await?)
    }

    /// The account's status. Cheap; never waits on the core. A change is
    /// reported as `status_changed(None)`.
    #[must_use]
    pub fn account_status(&self) -> SyncAccountStatus {
        let status = self.inner.account_status();
        SyncAccountStatus {
            phase: status.phase.into(),
            read: status.read.zip(status.read_key).map(|(read, key)| {
                FleetReadResult::from_read(read.as_ref().clone(), FleetKey::from_shared(key))
            }),
            problems: status.problems.into_iter().map(Into::into).collect(),
            last_read_ms: status.last_read_ms,
            moved: status.moved.map(Into::into),
            yet_to_follow: status.yet_to_follow.map(|devices| {
                devices
                    .into_iter()
                    .map(|id| id.as_bytes().to_vec())
                    .collect()
            }),
            no_longer_served_by: status
                .no_longer_served_by
                .into_iter()
                .map(|node| node.0.to_vec())
                .collect(),
            new_recovery_code: status
                .new_recovery_code
                .map(|asks| SyncNewRecoveryCodeAsks {
                    keeps_this_device: asks.keeps_me,
                }),
        }
    }

    /// Whether the account has room for one more of its own devices, by
    /// its latest read. Cheap; never waits on the core. Ask before Add
    /// Device begins pairing: [`Self::share_fleet`] refuses the same way,
    /// but by then the new device is waiting for its bundle.
    ///
    /// # Errors
    /// [`SyncVerbError::NoAccount`] with no account named;
    /// [`SyncVerbError::AccountFull`]; [`SyncVerbError::FleetUnread`]
    /// before the account's first read (ask again).
    pub fn room_for_device(&self) -> Result<(), SyncVerbError> {
        Ok(self.inner.account_status().room_for_device()?)
    }

    /// Whether the account has room for one more vault, by its latest read.
    /// Cheap; never waits on the core. Ask before offering to sync a vault:
    /// [`Self::create_doc`] refuses the same way. With no account named,
    /// always room.
    ///
    /// # Errors
    /// [`SyncVerbError::AccountFull`]; [`SyncVerbError::FleetUnread`]
    /// before the account's first read (ask again).
    pub fn room_for_vault(&self) -> Result<(), SyncVerbError> {
        Ok(self.inner.account_status().room_for_vault()?)
    }

    /// Whether the account has room for one more Person, by its latest
    /// read. Cheap; never waits on the core. Ask before making an invite or
    /// opening one: [`Self::write_fleet`] refuses the record of it the same
    /// way. With someone to be verified again there is room for their invite
    /// in a full account too, unless another is waiting: cancel that one.
    ///
    /// # Errors
    /// [`SyncVerbError::NoAccount`] with no account named;
    /// [`SyncVerbError::AccountFull`]; [`SyncVerbError::FleetUnread`]
    /// before the account's first read (ask again).
    pub fn room_for_person(&self) -> Result<(), SyncVerbError> {
        Ok(self.inner.account_status().room_for_person()?)
    }

    /// Creates a fleet document for a new account, returning its id. Name
    /// it with [`Self::set_account`] once the account is stored.
    ///
    /// # Errors
    /// [`SyncVerbError`].
    pub async fn create_fleet(&self) -> Result<Vec<u8>, SyncVerbError> {
        Ok(self.inner.create_fleet().await?.0.to_vec())
    }

    /// Joins the fleet document an account device shared as `ticket` (in
    /// the pairing bundle), returning its id.
    ///
    /// # Errors
    /// [`SyncVerbError`].
    pub async fn join_fleet(&self, ticket: String) -> Result<Vec<u8>, SyncVerbError> {
        Ok(self.inner.join_fleet(ticket).await?.0.to_vec())
    }

    /// A ticket for the account's fleet document, for the pairing bundle a
    /// new device joins with. Refused while the account has the most
    /// devices it may, or before its first read: ask before pairing begins
    /// ([`Self::room_for_device`]), so the new device isn't left waiting.
    ///
    /// # Errors
    /// [`SyncVerbError::NoAccount`]; [`SyncVerbError::AccountFull`];
    /// [`SyncVerbError::FleetUnread`] (ask again); or another
    /// [`SyncVerbError`].
    pub async fn share_fleet(&self) -> Result<String, SyncVerbError> {
        Ok(self.inner.share_fleet().await?)
    }

    /// Signs `record` with this device's keys, seals it and writes it to
    /// the fleet document.
    ///
    /// # Errors
    /// [`SyncVerbError::NoAccount`], [`SyncVerbError::NotEnrolled`],
    /// [`SyncVerbError::Unsealable`] if the record isn't this account's,
    /// [`SyncVerbError::ReleaseInFlight`] for a holding of a vault whose
    /// release is waiting to be heard, [`SyncVerbError::MoveInFlight`] while
    /// the account moves to a new fleet document or the document read names
    /// a successor (write once the move is named; a removed device gets this
    /// until it forgets the account), [`SyncVerbError::AccountFull`] or
    /// [`SyncVerbError::FleetUnread`] for the invite of someone new
    /// ([`Self::room_for_person`]), or another [`SyncVerbError`]. Of a
    /// write that lands in a document the account has left, following the
    /// move carries over a holding, an invite or what this device is, where
    /// newer than its copy in the new document, and its pins, links and ends
    /// of People, where the new document lacks them; any other kind reaches
    /// the new document only if the device that moved the account had read it.
    pub async fn write_fleet(&self, record: FleetRecordInput) -> Result<(), SyncVerbError> {
        let identity = self
            .inner
            .account_status()
            .identity
            .ok_or(SyncVerbError::NoAccount)?;
        let record = record
            .into_record(&identity)
            .map_err(|_| SyncVerbError::Unsealable)?;
        Ok(self.inner.write_fleet(record).await?)
    }

    /// The service's node, binding it if need be, for pairing on its
    /// endpoint and for its ids. Ask again after the node is lost; anything
    /// opened on an older node is gone with it.
    ///
    /// # Errors
    /// [`SyncVerbError::NodeUnavailable`] or [`SyncVerbError::ShutDown`].
    pub async fn account_node(&self) -> Result<Arc<SyncAccountNode>, SyncVerbError> {
        let transport = self.inner.node().await?;
        Ok(Arc::new(SyncAccountNode {
            node: Arc::clone(transport.node()),
            author: ks::Transport::author_id(transport.as_ref()).0.to_vec(),
        }))
    }
}

/// The sync service's node, as pairing and enrolment see it: its ids, and
/// the pairing endpoint. It reaches no document; those stay the core's.
#[derive(uniffi::Object)]
pub struct SyncAccountNode {
    node: Arc<IrohNode>,
    author: Vec<u8>,
}

type PairingResult<T> = Result<T, PairingTransportError>;

#[uniffi::export(async_runtime = "tokio")]
impl SyncAccountNode {
    /// The author this node writes document entries under, for this
    /// device's enrolment.
    #[must_use]
    pub fn author_id(&self) -> Vec<u8> {
        self.author.clone()
    }

    /// The endpoint id this node syncs and pairs from, for this device's
    /// enrolment.
    #[must_use]
    pub fn endpoint_id(&self) -> Vec<u8> {
        self.node.pairing_endpoint_id()
    }

    /// Listens for pairing links in `role`.
    ///
    /// # Errors
    /// [`PairingTransportError`].
    pub fn pairing_listen(
        &self,
        role: PairingRole,
        kind: PairingTransportKind,
    ) -> PairingResult<Arc<PairingListener>> {
        self.node.pairing_listen(role, kind)
    }

    /// Calls a device showing a code, to type it.
    ///
    /// # Errors
    /// [`PairingTransportError`].
    pub async fn pairing_call(
        &self,
        target: PairingTarget,
        kind: PairingTransportKind,
    ) -> PairingResult<Arc<PairingLink>> {
        self.node.pairing_call(target, kind).await
    }

    /// Approaches a device that will type this device's code.
    ///
    /// # Errors
    /// [`PairingTransportError`].
    pub async fn pairing_approach(
        &self,
        target: PairingTarget,
        kind: PairingTransportKind,
    ) -> PairingResult<Arc<PairingLink>> {
        self.node.pairing_approach(target, kind).await
    }

    /// Knocks on an inviter's endpoint for the invite `invite_id`.
    ///
    /// # Errors
    /// [`PairingTransportError`].
    pub async fn pairing_knock(
        &self,
        target: PairingTarget,
        invite_id: Vec<u8>,
    ) -> PairingResult<PairingKnockAnswer> {
        self.node.pairing_knock(target, invite_id).await
    }

    /// A link another device can reach this one by, saying whether this
    /// device is `set_up` and its `kind`.
    ///
    /// # Errors
    /// [`PairingTransportError`].
    pub fn pairing_device_link(
        &self,
        set_up: bool,
        kind: PairingDeviceKind,
    ) -> PairingResult<String> {
        self.node.pairing_device_link(set_up, kind)
    }

    /// What to advertise on the local network for pairing, saying whether
    /// this device is `set_up` and its `kind`.
    ///
    /// # Errors
    /// [`PairingTransportError`].
    pub fn pairing_advertisement(
        &self,
        set_up: bool,
        kind: PairingDeviceKind,
    ) -> PairingResult<PairingAdvertisement> {
        self.node.pairing_advertisement(set_up, kind)
    }

    /// Opens the invite book with the invites stored earlier, returning
    /// those left out.
    ///
    /// # Errors
    /// [`PairingTransportError`].
    pub fn pairing_open_invite_book(
        &self,
        stored: Vec<PairingInviteRecord>,
        listener: Arc<dyn PairingInviteListener>,
    ) -> PairingResult<Vec<PairingInviteRecord>> {
        self.node.pairing_open_invite_book(stored, listener)
    }

    /// Issues an invite from the account whose identity key's id is
    /// `inviter_identity_id`.
    ///
    /// # Errors
    /// [`PairingTransportError`].
    pub fn pairing_issue_invite(
        &self,
        inviter_identity_id: Vec<u8>,
        inviter_name: String,
        lifetime_secs: u64,
    ) -> PairingResult<PairingIssuedInvite> {
        self.node
            .pairing_issue_invite(inviter_identity_id, inviter_name, lifetime_secs)
    }

    /// Retires an invite; whether it was outstanding.
    ///
    /// # Errors
    /// [`PairingTransportError`].
    pub fn pairing_retire_invite(&self, invite_id: Vec<u8>) -> PairingResult<bool> {
        self.node.pairing_retire_invite(invite_id)
    }

    /// The invites in the book, to store.
    ///
    /// # Errors
    /// [`PairingTransportError`].
    pub fn pairing_invites(&self) -> PairingResult<Vec<PairingInviteRecord>> {
        self.node.pairing_invites()
    }
}

impl From<ks::AccountPhase> for SyncAccountPhase {
    fn from(p: ks::AccountPhase) -> Self {
        match p {
            ks::AccountPhase::NoAccount => Self::NoAccount,
            ks::AccountPhase::Opening => Self::Opening,
            ks::AccountPhase::Open => Self::Open,
            ks::AccountPhase::Missing => Self::Missing,
            ks::AccountPhase::Waiting => Self::Waiting,
        }
    }
}

impl From<ks::AccountProblem> for SyncAccountProblem {
    fn from(p: ks::AccountProblem) -> Self {
        match p {
            ks::AccountProblem::Mismatch => Self::Mismatch,
            ks::AccountProblem::TooManyEntries => Self::TooManyEntries,
            ks::AccountProblem::Incomplete => Self::Incomplete,
            ks::AccountProblem::KeptTooLarge => Self::KeptTooLarge,
        }
    }
}
