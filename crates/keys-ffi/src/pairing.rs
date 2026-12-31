//! Pairing across the FFI: the [`keys_pairing`] sheets, keys and verified
//! session, as uniffi objects.
//!
//! The client owns the transport: it moves the opaque messages these objects
//! produce between the two devices, and tells each sheet and session which
//! endpoint id the transport authenticated each message as (never one read
//! out of the message). Everything else (the code, the run budget, expiry,
//! the exchange, key confirmation) happens behind this seam.
//!
//! **What a client must do, because nothing here can do it for it:**
//! - Carry each run on one ordered, reliable connection, a new one per run,
//!   and send a sheet's reply only to the sender of the message it answers.
//! - Keep carrying messages for as long as a sheet's response has a reply:
//!   don't count them. A device pairing takes four; a Person pairing takes
//!   six, because each side's signed key set follows the confirmations,
//!   inside the session, before either sheet reports the pairing verified.
//! - Never resubmit a code by itself, whatever the outcome (a "busy"
//!   refusal included: someone else's Hello may have used the code up). The
//!   person retypes.
//! - Open a new sheet after a dead end only on the person's say-so. The run
//!   budget lives in the sheet, so reopening automatically would undo it.
//! - Treat a displaying side as paired only at
//!   [`PairingDisplayStatus::Verified`], not at `VerifiedAwaitingPeer`.
//!
//! **Secrets that cross the seam**, as plain values the client must not log:
//! the displayed code ([`PairingDisplaySheet::shown_code`]), the typed code
//! ([`PairingTypeSheet::submit_code`]), and every session payload in the
//! clear ([`PairingSession::seal`], [`PairingSession::open`], and the fleet
//! ticket of a device pairing's bundle, in `add_device`). Rust can't
//! wipe the copies the foreign side holds.

// uniffi exports take owned arguments.
#![allow(clippy::needless_pass_by_value)]

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use keys_pairing as kp;
use keys_pairing::hybrid::{KEM_PUBLIC_BYTES, KEY_ID_BYTES, KemPublic, KeyId};

/// Errors from driving pairing objects. A run that fails is not one of these:
/// it's a [`PairingOutcomeFfi`].
#[derive(Debug, thiserror::Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum PairingFfiError {
    /// The system random source failed.
    #[error("the system random source failed")]
    Random,
    /// A typed code is exactly six ASCII digits.
    #[error("a pairing code is exactly six digits")]
    MalformedCode,
    /// The call doesn't apply to the sheet's current state.
    #[error("the pairing sheet is not in a state that allows this")]
    WrongState,
    /// An endpoint id or public key wasn't its type's length (32 bytes,
    /// 1,216 for an X-Wing key, or 1,984 for an account's identity key).
    #[error("an endpoint id or public key isn't its type's length")]
    InvalidKeyLength,
    /// A session frame was out of sequence or didn't authenticate; the
    /// session refuses everything from now on.
    #[error("the session frame was rejected")]
    FrameRejected,
    /// The message handed to a session didn't come from its peer. Nothing
    /// changed.
    #[error("the message is not from this session's peer")]
    SessionWrongSender,
    /// The message handed to a session isn't a session frame (a late
    /// exchange message, say). Nothing changed.
    #[error("the message is not a session frame")]
    SessionNotAFrame,
    /// The session has sent all the frames it can.
    #[error("the session has sent all the frames it can")]
    SessionExhausted,
    /// The payload handed to a session is too large for one frame. Nothing
    /// changed.
    #[error("the payload is too large for one session frame")]
    SessionPayloadTooLarge,
    /// The displaying side can't send until it has opened a frame from the
    /// typing side (which proves the typing side verified it).
    #[error("the session can't send until the other side has spoken")]
    SessionAwaitingPeer,
    /// A frame from the peer opened but carried another kind of payload
    /// than the one expected: in a device pairing, the other side is playing
    /// the same part as this one. The session refuses everything from now
    /// on.
    #[error("the session frame carried another kind of payload than expected")]
    SessionUnexpectedFrame,
    /// A frame of the other kind of pairing's: a device pairing's frame in a
    /// Person pairing's session, or the reverse. Nothing changed.
    #[error("that kind of frame doesn't belong in this kind of pairing")]
    SessionWrongPairingKind,
    /// A device pairing's frame of the right kind whose payload isn't one.
    #[error("the frame's payload is not well formed")]
    AddDeviceMalformed,
    /// The new device's keys can't be enrolled.
    #[error("the new device's keys can't be enrolled")]
    AddDeviceUnusableKeys,
    /// An enrolment isn't signed by the account it should be: the bundle's
    /// own, or this device's, for a device already in an account.
    #[error("the enrolment isn't signed by the account")]
    AddDeviceNotSignedByAccount,
    /// The new device's keys aren't signed by it over this pairing's
    /// endpoint, or the bundle's enrolment carries no request of the device
    /// it names.
    #[error("the device's keys aren't signed by that device over this pairing")]
    AddDeviceNotSignedByDevice,
    /// The enrolment isn't of this device: the bundle's, or the one given as
    /// this device's own (or that one isn't its account's).
    #[error("the enrolment is not of this device")]
    AddDeviceNotThisDevice,
    /// The enrolment the other device sent as its own is of a device at
    /// another endpoint.
    #[error("the enrolment is not of the device at the other end")]
    AddDeviceNotTheOtherDevice,
    /// The fleet ticket is empty, too long or not printable ASCII. Nothing
    /// was sent.
    #[error("the fleet ticket can't go in a bundle")]
    AddDeviceInvalidTicket,
    /// The bundle's backup key isn't vouched for by its account's recovery
    /// key, or doesn't reach its identity key. Nothing was sent, or nothing
    /// is installed.
    #[error("the bundle's backup key isn't vouched for by its account")]
    AddDeviceBackupKeyNotVouched,
}

impl From<kp::PairingError> for PairingFfiError {
    fn from(error: kp::PairingError) -> Self {
        match error {
            kp::PairingError::Random => Self::Random,
            kp::PairingError::MalformedCode => Self::MalformedCode,
            kp::PairingError::WrongState => Self::WrongState,
        }
    }
}

impl From<kp::SessionError> for PairingFfiError {
    fn from(error: kp::SessionError) -> Self {
        match error {
            kp::SessionError::FrameRejected => Self::FrameRejected,
            kp::SessionError::WrongSender => Self::SessionWrongSender,
            kp::SessionError::NotAFrame => Self::SessionNotAFrame,
            kp::SessionError::Exhausted => Self::SessionExhausted,
            kp::SessionError::PayloadTooLarge => Self::SessionPayloadTooLarge,
            kp::SessionError::AwaitingPeer => Self::SessionAwaitingPeer,
            kp::SessionError::UnexpectedFrame => Self::SessionUnexpectedFrame,
            kp::SessionError::WrongPairingKind => Self::SessionWrongPairingKind,
        }
    }
}

pub(crate) fn key32(bytes: &[u8]) -> Result<[u8; kp::keys::PUBLIC_KEY_BYTES], PairingFfiError> {
    key32_or(bytes, PairingFfiError::InvalidKeyLength)
}

/// An X-Wing public key from the foreign side's bytes: `wrong_length` if
/// they aren't 1,216 bytes, `unusable` if they aren't an X-Wing key.
pub(crate) fn kem_public_or<E>(bytes: &[u8], wrong_length: E, unusable: E) -> Result<KemPublic, E> {
    let bytes: &[u8; KEM_PUBLIC_BYTES] = bytes.try_into().map_err(|_| wrong_length)?;
    KemPublic::from_bytes(bytes).map_err(|_| unusable)
}

/// A 32-byte key from the foreign side's bytes, or `wrong_length`.
pub(crate) fn key32_or<E>(
    bytes: &[u8],
    wrong_length: E,
) -> Result<[u8; kp::keys::PUBLIC_KEY_BYTES], E> {
    bytes.try_into().map_err(|_| wrong_length)
}

/// A key's id from the foreign side's bytes: `wrong_length` unless they are
/// [`KEY_ID_BYTES`] long. Any such bytes are an id.
pub(crate) fn key_id_or<E>(bytes: &[u8], wrong_length: E) -> Result<KeyId, E> {
    let bytes: [u8; KEY_ID_BYTES] = bytes.try_into().map_err(|_| wrong_length)?;
    Ok(KeyId::from_bytes(bytes))
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// The pairing policy's numbers, as the engine sets them: for a client to
/// show ("you have N tries", a countdown), never to enforce.
#[derive(uniffi::Record, Debug, Clone, Copy, PartialEq, Eq)]
pub struct PairingPolicy {
    /// Runs a sheet allows before it becomes a dead end.
    pub max_runs_per_sheet: u8,
    /// How long a displayed code stays usable.
    pub code_lifetime_ms: u64,
    /// How long each wait of a run may take before the run counts as failed.
    pub run_timeout_ms: u64,
}

/// The pairing policy's numbers.
#[uniffi::export]
#[must_use]
pub fn pairing_policy() -> PairingPolicy {
    PairingPolicy {
        max_runs_per_sheet: kp::sheet::MAX_RUNS_PER_SHEET,
        code_lifetime_ms: millis(kp::sheet::CODE_LIFETIME),
        run_timeout_ms: millis(kp::sheet::RUN_TIMEOUT),
    }
}

// ─── keys ───────────────────────────────────────────────────────────────────

/// An account's public key set: what a Person verifies.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct PairingAccountPublicKeys {
    pub identity: Vec<u8>,
    pub recovery: Vec<u8>,
    pub encryption: Vec<u8>,
}

impl From<&kp::AccountPublicKeys> for PairingAccountPublicKeys {
    fn from(keys: &kp::AccountPublicKeys) -> Self {
        Self {
            identity: keys.identity.to_vec(),
            recovery: keys.recovery.to_vec(),
            encryption: keys.encryption.as_bytes().to_vec(),
        }
    }
}

/// A device's public key set.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct PairingDevicePublicKeys {
    pub signing: Vec<u8>,
    pub relay: Vec<u8>,
    pub vault: Vec<u8>,
}

impl From<&kp::DevicePublicKeys> for PairingDevicePublicKeys {
    fn from(keys: &kp::DevicePublicKeys) -> Self {
        Self {
            signing: keys.signing.to_vec(),
            relay: keys.relay.as_bytes().to_vec(),
            vault: keys.vault.as_bytes().to_vec(),
        }
    }
}

impl PairingDevicePublicKeys {
    /// The keys as the core takes them: `wrong_length()` for one that isn't
    /// its type's length, `unusable()` for a relay or vault key that isn't
    /// an X-Wing key.
    pub(crate) fn to_core<E>(
        &self,
        wrong_length: impl Fn() -> E,
        unusable: impl Fn() -> E,
    ) -> Result<kp::DevicePublicKeys, E> {
        Ok(kp::DevicePublicKeys {
            signing: self
                .signing
                .as_slice()
                .try_into()
                .map_err(|_| wrong_length())?,
            relay: kem_public_or(&self.relay, wrong_length(), unusable())?,
            vault: kem_public_or(&self.vault, wrong_length(), unusable())?,
        })
    }
}

/// An account's keys. The private halves stay on the Rust side.
#[derive(uniffi::Object)]
pub struct PairingAccountKeys {
    pub(crate) inner: Arc<kp::AccountKeys>,
}

#[uniffi::export]
impl PairingAccountKeys {
    #[must_use]
    pub fn public_keys(&self) -> PairingAccountPublicKeys {
        (&self.inner.public_keys()).into()
    }

    /// The id of the account's identity key, the hash of the key under its
    /// role: what an invite names the inviting account by
    /// (`pairing_issue_invite`).
    #[must_use]
    pub fn identity_id(&self) -> Vec<u8> {
        self.inner.identity_id().as_bytes().to_vec()
    }
}

/// The recovery secret, handed back once at account generation. It crosses
/// the seam only as the recovery code (`recovery_code`, in `account.rs`).
#[derive(uniffi::Object)]
pub struct PairingRecoverySecret {
    pub(crate) inner: kp::RecoverySecret,
}

/// A freshly generated account.
#[derive(uniffi::Record)]
pub struct GeneratedPairingAccount {
    pub keys: Arc<PairingAccountKeys>,
    pub recovery_secret: Arc<PairingRecoverySecret>,
}

/// Generates a fresh account: identity, encryption and recovery keys.
///
/// # Errors
/// [`PairingFfiError::Random`] if the system random source fails.
#[uniffi::export]
pub fn generate_pairing_account() -> Result<GeneratedPairingAccount, PairingFfiError> {
    let (keys, recovery) = kp::AccountKeys::generate()?;
    Ok(GeneratedPairingAccount {
        keys: Arc::new(PairingAccountKeys {
            inner: Arc::new(keys),
        }),
        recovery_secret: Arc::new(PairingRecoverySecret { inner: recovery }),
    })
}

/// One device's keys. The private halves stay on the Rust side.
#[derive(uniffi::Object)]
pub struct PairingDeviceKeys {
    pub(crate) inner: kp::DeviceKeys,
}

#[uniffi::export]
impl PairingDeviceKeys {
    /// Generates a fresh device key set.
    ///
    /// # Errors
    /// [`PairingFfiError::Random`] if the system random source fails.
    #[uniffi::constructor]
    pub fn generate() -> Result<Arc<Self>, PairingFfiError> {
        Ok(Arc::new(Self {
            inner: kp::DeviceKeys::generate()?,
        }))
    }

    #[must_use]
    pub fn public_keys(&self) -> PairingDevicePublicKeys {
        (&self.inner.public_keys()).into()
    }

    /// The device's id in the account: its signing key's id, the hash of
    /// the key under its role. Records and statements name the device by
    /// it, never by the key.
    #[must_use]
    pub fn device_id(&self) -> Vec<u8> {
        self.inner.public_keys().device_id().as_bytes().to_vec()
    }
}

// ─── credentials, clock, outcomes ───────────────────────────────────────────

/// What this side brings to a pairing.
#[derive(uniffi::Enum)]
pub enum PairingCredentials {
    /// Another of this account's devices.
    Device,
    /// Another person's account. `expected_peer_identity_id` is the id of
    /// the identity key this side expects them to have (from an invite it
    /// holds), if any.
    Person {
        account: Arc<PairingAccountKeys>,
        expected_peer_identity_id: Option<Vec<u8>>,
    },
}

impl PairingCredentials {
    fn into_engine(self) -> Result<kp::Credentials, PairingFfiError> {
        Ok(match self {
            Self::Device => kp::Credentials::Device,
            Self::Person {
                account,
                expected_peer_identity_id,
            } => kp::Credentials::Person {
                account: Arc::clone(&account.inner),
                expected_peer_identity: expected_peer_identity_id
                    .as_deref()
                    .map(|id| key_id_or(id, PairingFfiError::InvalidKeyLength))
                    .transpose()?,
            },
        })
    }
}

/// A clock that moves only when told to: test scaffolding, so the headless
/// driver can step a sheet past its code lifetime or run timeout. Built only
/// with the `pairing-test-clock` feature, which client builds leave off: a
/// sheet on this clock never expires a code or times a run out by itself.
#[cfg(feature = "pairing-test-clock")]
#[derive(uniffi::Object, Default)]
pub struct PairingTestClock {
    inner: Arc<kp::ManualClock>,
}

#[cfg(feature = "pairing-test-clock")]
#[uniffi::export]
impl PairingTestClock {
    #[uniffi::constructor]
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn advance_ms(&self, ms: u64) {
        self.inner.advance(Duration::from_millis(ms));
    }
}

/// Why the displaying side is showing the code it is showing.
#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingCodeReason {
    Opened,
    Rerolled,
    Expired,
    RunFailed,
}

impl From<kp::CodeReason> for PairingCodeReason {
    fn from(reason: kp::CodeReason) -> Self {
        match reason {
            kp::CodeReason::Opened => Self::Opened,
            kp::CodeReason::Rerolled => Self::Rerolled,
            kp::CodeReason::Expired => Self::Expired,
            kp::CodeReason::RunFailed => Self::RunFailed,
        }
    }
}

/// Why a displaying side turned a message away without a run.
#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingRefuseReason {
    RunFailed,
    CodeExpired,
    Busy,
    DeadEnd,
    Unsupported,
}

impl From<kp::RefuseReason> for PairingRefuseReason {
    fn from(reason: kp::RefuseReason) -> Self {
        match reason {
            kp::RefuseReason::RunFailed => Self::RunFailed,
            kp::RefuseReason::CodeExpired => Self::CodeExpired,
            kp::RefuseReason::Busy => Self::Busy,
            kp::RefuseReason::DeadEnd => Self::DeadEnd,
            kp::RefuseReason::Unsupported => Self::Unsupported,
        }
    }
}

/// Why a run ended without verifying. Every one reads the same to the person
/// ("that code didn't work"); the distinction is for diagnostics.
#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingFailure {
    MalformedMessage,
    InvalidShare,
    ConfirmationFailed,
    InvalidPeerKeys,
    UnexpectedPeerIdentity,
    Random,
    RefusedByPeer,
    PeerDeadEnd,
    TimedOut,
    Abandoned,
}

impl From<kp::Failure> for PairingFailure {
    fn from(failure: kp::Failure) -> Self {
        match failure {
            kp::Failure::Exchange(run) => match run {
                kp::RunFailure::MalformedMessage => Self::MalformedMessage,
                kp::RunFailure::InvalidShare => Self::InvalidShare,
                kp::RunFailure::ConfirmationFailed => Self::ConfirmationFailed,
                kp::RunFailure::InvalidPeerKeys => Self::InvalidPeerKeys,
                kp::RunFailure::UnexpectedPeerIdentity => Self::UnexpectedPeerIdentity,
                kp::RunFailure::Random => Self::Random,
            },
            kp::Failure::RefusedByPeer => Self::RefusedByPeer,
            kp::Failure::PeerDeadEnd => Self::PeerDeadEnd,
            kp::Failure::TimedOut => Self::TimedOut,
            kp::Failure::Abandoned => Self::Abandoned,
        }
    }
}

/// What handling a message (or abandoning a run) meant.
#[derive(uniffi::Enum)]
pub enum PairingOutcomeFfi {
    /// The run goes on; send the reply.
    Continue,
    /// Turned away without a run; nothing spent.
    NoRun { reason: PairingRefuseReason },
    /// The run failed and its code is burnt.
    RunFailed {
        failure: PairingFailure,
        runs_left: u8,
    },
    /// The run failed and the sheet is spent.
    DeadEnd { failure: PairingFailure },
    /// This side verified the other and holds a session; in a Person
    /// pairing that includes having checked the other account's signed key
    /// set, so [`PairingSession::peer_account`] is set. On the typing side
    /// everything has now verified. On the displaying side its own last
    /// message (its confirmation, or in a Person pairing its key set) is
    /// only now on its way: it is **not paired yet** (see
    /// [`PairingDisplayStatus::VerifiedAwaitingPeer`]).
    Verified { session: Arc<PairingSession> },
    /// The message isn't one this sheet answers from that sender, in its
    /// present state: on the typing side, anything not from the displaying
    /// endpoint, and anything but a refusal when no run is in flight (a late
    /// or duplicated message); on the displaying side, anything but a Hello
    /// from an endpoint that has no run in flight. Nothing changed; send
    /// nothing.
    Ignored,
}

impl From<kp::Outcome> for PairingOutcomeFfi {
    fn from(outcome: kp::Outcome) -> Self {
        match outcome {
            kp::Outcome::Continue => Self::Continue,
            kp::Outcome::NoRun(reason) => Self::NoRun {
                reason: reason.into(),
            },
            kp::Outcome::RunFailed { failure, runs_left } => Self::RunFailed {
                failure: failure.into(),
                runs_left,
            },
            kp::Outcome::DeadEnd { failure } => Self::DeadEnd {
                failure: failure.into(),
            },
            kp::Outcome::Verified(session) => Self::Verified {
                session: Arc::new(PairingSession {
                    inner: Mutex::new(*session),
                }),
            },
            kp::Outcome::Ignored => Self::Ignored,
        }
    }
}

/// A sheet's answer to a message: what to send back, if anything, and what
/// it means.
#[derive(uniffi::Record)]
pub struct PairingResponse {
    pub reply: Option<Vec<u8>>,
    pub outcome: PairingOutcomeFfi,
}

impl From<kp::Response> for PairingResponse {
    fn from(response: kp::Response) -> Self {
        Self {
            reply: response.reply,
            outcome: response.outcome.into(),
        }
    }
}

// ─── the displaying sheet ───────────────────────────────────────────────────

/// What a displaying sheet is doing. It never carries the code itself (see
/// [`PairingDisplaySheet::shown_code`]), so it is safe to log.
#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingDisplayStatus {
    /// Showing a code, usable for `expires_in_ms` more.
    ShowingCode {
        reason: PairingCodeReason,
        expires_in_ms: u64,
        runs_left: u8,
    },
    Running,
    /// This side verified the typing side and holds a session, but hasn't
    /// yet heard from the typing side on it. **Not paired yet**: if the
    /// typing side stays silent, give the pairing up.
    VerifiedAwaitingPeer,
    /// Both sides verified.
    Verified,
    DeadEnd,
}

/// The sheet on the side that shows the code.
#[derive(uniffi::Object)]
pub struct PairingDisplaySheet {
    inner: Mutex<kp::DisplaySheet>,
}

impl PairingDisplaySheet {
    fn open_with(
        credentials: PairingCredentials,
        own_endpoint: &[u8],
        clock: Arc<dyn kp::Clock>,
    ) -> Result<Arc<Self>, PairingFfiError> {
        let sheet =
            kp::DisplaySheet::open(credentials.into_engine()?, key32(own_endpoint)?, clock)?;
        Ok(Arc::new(Self {
            inner: Mutex::new(sheet),
        }))
    }
}

#[uniffi::export]
impl PairingDisplaySheet {
    /// Opens a sheet on the endpoint `own_endpoint` and draws its first code.
    ///
    /// # Errors
    /// [`PairingFfiError::InvalidKeyLength`] for a malformed endpoint id or
    /// expected identity; [`PairingFfiError::Random`] if the random source
    /// fails.
    #[uniffi::constructor]
    pub fn open(
        credentials: PairingCredentials,
        own_endpoint: Vec<u8>,
    ) -> Result<Arc<Self>, PairingFfiError> {
        Self::open_with(credentials, &own_endpoint, Arc::new(kp::SystemClock::new()))
    }

    /// What the sheet is doing now. Replaces an expired code first, so poll
    /// this to keep the shown code current.
    ///
    /// # Errors
    /// [`PairingFfiError::Random`] if a replacement code can't be drawn.
    pub fn status(&self) -> Result<PairingDisplayStatus, PairingFfiError> {
        Ok(match lock(&self.inner).status()? {
            kp::DisplayStatus::ShowingCode {
                code: _,
                reason,
                expires_in,
                runs_left,
            } => PairingDisplayStatus::ShowingCode {
                reason: reason.into(),
                expires_in_ms: millis(expires_in),
                runs_left,
            },
            kp::DisplayStatus::Running => PairingDisplayStatus::Running,
            kp::DisplayStatus::VerifiedAwaitingPeer => PairingDisplayStatus::VerifiedAwaitingPeer,
            kp::DisplayStatus::Verified => PairingDisplayStatus::Verified,
            kp::DisplayStatus::DeadEnd => PairingDisplayStatus::DeadEnd,
        })
    }

    /// The code to show (six ASCII digits), or `None` when the sheet isn't
    /// showing one. Replaces an expired code first, like [`Self::status`].
    ///
    /// The code is the pairing's live secret: put it on screen and nowhere
    /// else. It is kept out of [`PairingDisplayStatus`] so that logging a
    /// status can't log it.
    ///
    /// # Errors
    /// [`PairingFfiError::Random`] if a replacement code can't be drawn.
    pub fn shown_code(&self) -> Result<Option<String>, PairingFfiError> {
        Ok(match lock(&self.inner).status()? {
            kp::DisplayStatus::ShowingCode { code, .. } => Some(code.digits().to_string()),
            _ => None,
        })
    }

    /// Why this sheet's most recent failed run failed, if one has. A run
    /// that times out is failed by whichever call next looks at the clock,
    /// [`Self::status`] included, and a status carries no reason: read it
    /// here.
    pub fn last_failure(&self) -> Option<PairingFailure> {
        lock(&self.inner).last_failure().map(Into::into)
    }

    /// "New Code": a local re-roll. Spends no run.
    ///
    /// # Errors
    /// [`PairingFfiError::WrongState`] unless the sheet is showing a code.
    pub fn new_code(&self) -> Result<(), PairingFfiError> {
        Ok(lock(&self.inner).new_code()?)
    }

    /// Handles a message from `peer`, the endpoint id the transport
    /// authenticated it as.
    ///
    /// # Errors
    /// [`PairingFfiError::InvalidKeyLength`] for a malformed endpoint id;
    /// [`PairingFfiError::Random`] if the random source fails.
    pub fn handle(
        &self,
        peer: Vec<u8>,
        message: Vec<u8>,
    ) -> Result<PairingResponse, PairingFfiError> {
        Ok(lock(&self.inner).handle(key32(&peer)?, &message)?.into())
    }

    /// The run in flight is abandoned (its connection dropped, say). It counts
    /// as failed.
    ///
    /// # Errors
    /// [`PairingFfiError::WrongState`] if no run is in flight.
    pub fn abandon_run(&self) -> Result<PairingOutcomeFfi, PairingFfiError> {
        Ok(lock(&self.inner).abandon_run()?.into())
    }

    /// A connection to `peer` failed: abandons the run in flight if it is
    /// with that endpoint, and otherwise changes nothing (the outcome is
    /// `Ignored`). A displaying sheet can be reached by several endpoints
    /// at once and runs with one of them, so this, not
    /// [`Self::abandon_run`], is what to call when a connection drops.
    ///
    /// # Errors
    /// [`PairingFfiError::InvalidKeyLength`] for a malformed endpoint id;
    /// [`PairingFfiError::Random`] if the next code can't be drawn.
    pub fn abandon_run_of(&self, peer: Vec<u8>) -> Result<PairingOutcomeFfi, PairingFfiError> {
        Ok(lock(&self.inner).abandon_run_of(key32(&peer)?)?.into())
    }
}

#[cfg(feature = "pairing-test-clock")]
#[uniffi::export]
impl PairingDisplaySheet {
    /// [`Self::open`] on a [`PairingTestClock`]. Test scaffolding.
    ///
    /// # Errors
    /// As [`Self::open`].
    #[uniffi::constructor]
    pub fn open_with_test_clock(
        credentials: PairingCredentials,
        own_endpoint: Vec<u8>,
        clock: Arc<PairingTestClock>,
    ) -> Result<Arc<Self>, PairingFfiError> {
        Self::open_with(credentials, &own_endpoint, clock.inner.clone())
    }
}

// ─── the typing sheet ───────────────────────────────────────────────────────

/// What a typing sheet is doing.
#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingTypeStatus {
    AwaitingCode { runs_left: u8 },
    Running,
    Verified,
    DeadEnd,
}

/// The sheet on the side that types the code.
#[derive(uniffi::Object)]
pub struct PairingTypeSheet {
    inner: Mutex<kp::TypeSheet>,
}

impl PairingTypeSheet {
    fn open_with(
        credentials: PairingCredentials,
        own_endpoint: &[u8],
        display_endpoint: &[u8],
        clock: Arc<dyn kp::Clock>,
    ) -> Result<Arc<Self>, PairingFfiError> {
        let sheet = kp::TypeSheet::open(
            credentials.into_engine()?,
            key32(own_endpoint)?,
            key32(display_endpoint)?,
            clock,
        );
        Ok(Arc::new(Self {
            inner: Mutex::new(sheet),
        }))
    }
}

#[uniffi::export]
impl PairingTypeSheet {
    /// Opens a sheet on `own_endpoint` to pair with the displaying side at
    /// `display_endpoint`.
    ///
    /// # Errors
    /// [`PairingFfiError::InvalidKeyLength`] for a malformed endpoint id or
    /// expected identity.
    #[uniffi::constructor]
    pub fn open(
        credentials: PairingCredentials,
        own_endpoint: Vec<u8>,
        display_endpoint: Vec<u8>,
    ) -> Result<Arc<Self>, PairingFfiError> {
        Self::open_with(
            credentials,
            &own_endpoint,
            &display_endpoint,
            Arc::new(kp::SystemClock::new()),
        )
    }

    pub fn status(&self) -> PairingTypeStatus {
        match lock(&self.inner).status() {
            kp::TypeStatus::AwaitingCode { runs_left } => {
                PairingTypeStatus::AwaitingCode { runs_left }
            }
            kp::TypeStatus::Running => PairingTypeStatus::Running,
            kp::TypeStatus::Verified => PairingTypeStatus::Verified,
            kp::TypeStatus::DeadEnd => PairingTypeStatus::DeadEnd,
        }
    }

    /// Why this sheet's most recent failed run failed, if one has. A run
    /// that times out is failed by whichever call next looks at the clock,
    /// [`Self::status`] included, and a status carries no reason: read it
    /// here.
    pub fn last_failure(&self) -> Option<PairingFailure> {
        lock(&self.inner).last_failure().map(Into::into)
    }

    /// The person typed `code` (exactly six ASCII digits; strip any grouping
    /// first). Starts a run; returns the message to send.
    ///
    /// # Errors
    /// [`PairingFfiError::MalformedCode`], [`PairingFfiError::WrongState`]
    /// unless the sheet is waiting for a code, or
    /// [`PairingFfiError::Random`].
    pub fn submit_code(&self, code: String) -> Result<Vec<u8>, PairingFfiError> {
        let code = kp::PairingCode::parse(&zeroize::Zeroizing::new(code))?;
        Ok(lock(&self.inner).submit_code(code)?)
    }

    /// Handles a message from `peer`, the endpoint id the transport
    /// authenticated it as. A message from anyone but the displaying side
    /// this sheet was opened against is ignored.
    ///
    /// # Errors
    /// [`PairingFfiError::InvalidKeyLength`] for a malformed endpoint id.
    pub fn handle(
        &self,
        peer: Vec<u8>,
        message: Vec<u8>,
    ) -> Result<PairingResponse, PairingFfiError> {
        Ok(lock(&self.inner).handle(key32(&peer)?, &message).into())
    }

    /// The run in flight is abandoned. It counts as failed.
    ///
    /// # Errors
    /// [`PairingFfiError::WrongState`] if no run is in flight.
    pub fn abandon_run(&self) -> Result<PairingOutcomeFfi, PairingFfiError> {
        Ok(lock(&self.inner).abandon_run()?.into())
    }
}

#[cfg(feature = "pairing-test-clock")]
#[uniffi::export]
impl PairingTypeSheet {
    /// [`Self::open`] on a [`PairingTestClock`]. Test scaffolding.
    ///
    /// # Errors
    /// As [`Self::open`].
    #[uniffi::constructor]
    pub fn open_with_test_clock(
        credentials: PairingCredentials,
        own_endpoint: Vec<u8>,
        display_endpoint: Vec<u8>,
        clock: Arc<PairingTestClock>,
    ) -> Result<Arc<Self>, PairingFfiError> {
        Self::open_with(
            credentials,
            &own_endpoint,
            &display_endpoint,
            clock.inner.clone(),
        )
    }
}

// ─── the verified session ───────────────────────────────────────────────────

/// What was paired.
#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingKindFfi {
    Device,
    Person,
}

/// What a Person pairing's session frame carries. A device pairing's
/// frames go through the Add Device methods (`add_device`) instead, which
/// parse each one.
#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingPayloadKind {
    /// A friendship's bootstrap, from the inviter.
    Friendship,
    /// The invitee's answer to it.
    Profile,
}

impl From<PairingPayloadKind> for kp::FrameKind {
    fn from(kind: PairingPayloadKind) -> Self {
        match kind {
            PairingPayloadKind::Friendship => Self::Friendship,
            PairingPayloadKind::Profile => Self::Profile,
        }
    }
}

/// A pairing's verified session: carries typed payloads both ways.
#[derive(uniffi::Object)]
pub struct PairingSession {
    inner: Mutex<kp::VerifiedSession>,
}

impl PairingSession {
    /// For a Person pairing, the other account's verified public keys: what
    /// a pin may name.
    pub(crate) fn verified_peer_account(&self) -> Option<kp::AccountPublicKeys> {
        lock(&self.inner).peer_account()
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, kp::VerifiedSession> {
        lock(&self.inner)
    }
}

#[uniffi::export]
impl PairingSession {
    pub fn kind(&self) -> PairingKindFfi {
        match lock(&self.inner).kind() {
            kp::PairingKind::Device => PairingKindFfi::Device,
            kp::PairingKind::Person => PairingKindFfi::Person,
        }
    }

    /// For a Person pairing, the other account's verified public keys.
    pub fn peer_account(&self) -> Option<PairingAccountPublicKeys> {
        lock(&self.inner).peer_account().as_ref().map(Into::into)
    }

    /// Whether the other side is known to hold this session too. Always
    /// true on the typing side. On the displaying side it turns true when
    /// the first frame this session opens from the typing side arrives:
    /// until then the displaying side can't tell a typing side that accepted
    /// its last message from one that never will, so treat the pairing as
    /// complete only once this is true.
    pub fn peer_confirmed(&self) -> bool {
        lock(&self.inner).peer_confirmed()
    }

    /// Seals `payload` as the next frame to send, a frame of `kind`. Person
    /// pairings only.
    ///
    /// # Errors
    /// [`PairingFfiError::SessionWrongPairingKind`] in a device pairing;
    /// [`PairingFfiError::SessionAwaitingPeer`] on the displaying side before
    /// this session has opened a frame from the typing side;
    /// [`PairingFfiError::SessionExhausted`];
    /// [`PairingFfiError::SessionPayloadTooLarge`]; or
    /// [`PairingFfiError::FrameRejected`] if the session is spoilt.
    pub fn seal(
        &self,
        kind: PairingPayloadKind,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>, PairingFfiError> {
        let payload = zeroize::Zeroizing::new(payload);
        Ok(lock(&self.inner).seal(kind.into(), &payload)?)
    }

    /// Opens the next frame received, given `sender`, the endpoint id the
    /// transport authenticated it as, expecting a frame of `expected`.
    /// Person pairings only.
    ///
    /// # Errors
    /// [`PairingFfiError::InvalidKeyLength`] for a malformed endpoint id;
    /// [`PairingFfiError::SessionWrongPairingKind`] in a device pairing.
    /// [`PairingFfiError::SessionUnexpectedFrame`] for a frame of another
    /// kind, after which the session refuses everything.
    /// [`PairingFfiError::SessionWrongSender`] for a message from anyone but
    /// the session's peer and [`PairingFfiError::SessionNotAFrame`] for one
    /// that isn't a session frame: neither touches the session.
    /// [`PairingFfiError::FrameRejected`] for a frame from the peer that is
    /// anything but the next one, intact; after one such rejection the
    /// session refuses everything.
    pub fn open(
        &self,
        sender: Vec<u8>,
        expected: PairingPayloadKind,
        frame: Vec<u8>,
    ) -> Result<Vec<u8>, PairingFfiError> {
        let plaintext = lock(&self.inner).open(key32(&sender)?, expected.into(), &frame)?;
        Ok(plaintext.to_vec())
    }
}
