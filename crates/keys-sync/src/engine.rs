//! The vault engine as the core sees it: something that merges a peer's
//! copy, and that reports every file it has accepted as the vault's own.
//!
//! A client attaches an engine when a vault unlocks and detaches it when the
//! vault locks; "locked" is the absence of an attached engine. The engine
//! stays the merge brain: its vault-identity, test-vault and KDF gates
//! decide what merges, and the core only decides when to ask.

use std::fmt;
use std::path::Path;
use std::sync::Arc;

use crate::host::{FailureCode, VaultKey};
use crate::ids::{ContentHash, DeviceId};

/// A file the engine accepted as the vault's own: the exact bytes it wrote,
/// ingested from disk or adopted, by content hash. The stat fields are a
/// hint for "maybe changed since", never a stand-in for the hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Vouched {
    pub hash: ContentHash,
    pub mtime_ms: i64,
    pub size: u64,
}

/// A point in the count an engine keeps of the changes to its mirror: later
/// ones are greater. Compared only with points from the same attached engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct MirrorPoint(pub i64);

/// How much of the engine's mirror a vouched file holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MirrorHeld {
    /// Every change up to this point. One made while the file was being
    /// written is past it.
    UpTo(MirrorPoint),
    /// The file replaced the mirror: a merge made before then and not saved
    /// is gone.
    Replaced,
    /// The file lacks something the mirror holds, and the engine hasn't
    /// accepted it as the vault's own: no merge is known to be in it until a
    /// later file is vouched for.
    Short,
}

/// Where an attached engine reports what it vouches for. Cheap to clone;
/// never blocks. A report from an engine since detached still counts: it
/// names a file that engine wrote, and a publish sends only bytes that hash
/// to the newest report, whichever engine made it.
#[derive(Clone)]
pub struct PersistenceTap {
    report: Arc<dyn Fn(Vouched, MirrorHeld) + Send + Sync>,
}

impl PersistenceTap {
    /// A tap that reports through `report`. The core makes one per attached
    /// engine; an engine's own tests can too.
    #[must_use]
    pub fn new(report: Arc<dyn Fn(Vouched, MirrorHeld) + Send + Sync>) -> Self {
        Self { report }
    }

    /// The engine saved, ingested or adopted the vault file whose bytes hash
    /// to `vouched.hash`, and that file holds `held` of its mirror. Or, with
    /// [`MirrorHeld::Short`], it met that file and couldn't bring it up to its
    /// mirror. An engine that met one before it had this tap says so as it
    /// takes the tap.
    pub fn vouched(&self, vouched: Vouched, held: MirrorHeld) {
        (self.report)(vouched, held);
    }
}

impl fmt::Debug for PersistenceTap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PersistenceTap")
    }
}

/// What merging a peer's copy did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngestOutcome {
    /// It changed the vault; the client's save path writes it out, and the
    /// save's report is what lets the core publish again.
    Merged,
    /// It changed nothing: the loop ends here, so nothing is saved or
    /// published.
    NoChange,
    /// It merged and parked conflicts for the user; as with
    /// [`Self::Merged`], the client's save path writes it out, and nothing
    /// is published until it has. The copy is offered again after the next
    /// unlock, until they are resolved.
    ParkedConflicts,
    /// It held conflicts for the user and changed nothing else, so nothing
    /// is saved or published for it. As with [`Self::ParkedConflicts`],
    /// the copy is offered again after the next unlock, until they are
    /// resolved.
    ConflictsHeld,
}

/// A merge that ran: what it did, and whether the vault file holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ingested {
    pub outcome: IngestOutcome,
    /// `None`: the vault file holds all the mirror does, so all the copy
    /// brought. Otherwise the point the mirror had reached: the copy counts as
    /// merged only once a file is vouched for that holds the mirror up to
    /// there. Owed also where the merge changed nothing but an earlier change
    /// isn't saved, or the file is short ([`MirrorHeld::Short`]): that may be
    /// why.
    pub owed: Option<MirrorPoint>,
}

/// A peer copy's KDF settings set against what this device will derive.
/// The engine classifies; the core decides what to do with each class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KdfBounds {
    /// Costlier than the most this device will derive for a peer.
    AboveCeiling,
    /// Cheaper than the strength floor.
    BelowFloor,
    /// Within bounds, so the user may approve it.
    Within {
        /// It is weaker than the vault's settings in some way, so approving
        /// it needs a fresh authentication.
        weakens: bool,
        /// It is stronger than the vault's settings: of the same family and
        /// parallelism, weaker in no respect and stronger in at least one.
        /// Never true of both of two settings set against each other.
        strengthens: bool,
        /// Low-memory processes (`AutoFill`) couldn't open a vault with it.
        exceeds_constrained: bool,
    },
}

impl KdfBounds {
    /// Whether settings judged so are adopted without asking: stronger than
    /// the vault's, and within the lowest ceiling of any process that must
    /// open the vault (the memory-constrained one), so adopting can't lock
    /// `AutoFill` out. Only for a copy from one of the account's own
    /// enrolled devices: a copy from another account's device is never
    /// adopted unasked, however its settings are judged, and the core marks
    /// it so ([`crate::PeerKdfChange::adopt_without_asking`]).
    #[must_use]
    pub fn adopts_without_asking(&self) -> bool {
        matches!(
            self,
            Self::Within {
                strengthens: true,
                exceeds_constrained: false,
                ..
            }
        )
    }
}

/// Names one set of KDF settings, salt and seeds aside: two copies with
/// the same settings have the same id. Opaque to the core, which only
/// compares ids, so a declined setting isn't asked about again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KdfCostId(pub [u8; 32]);

/// The KDF settings a peer's copy demands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerKdf {
    /// The settings in display form ("Argon2id (64 MB · 2 iter · 4
    /// threads)"), produced by the engine from the copy's header.
    pub proposed: String,
    pub bounds: KdfBounds,
    pub cost: KdfCostId,
}

/// Why a peer's copy didn't merge.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IngestError {
    /// The copy demands different KDF settings from the vault's: refused
    /// from its header alone, before any derive.
    #[error("the copy's KDF settings differ from the vault's")]
    KdfChange(PeerKdf),
    /// The copy is of a different vault.
    #[error("the copy is of a different vault")]
    VaultIdentityMismatch,
    /// The copy's test-vault marker differs from the vault's.
    #[error("the copy is the other kind of vault")]
    TestVaultMarkerMismatch,
    /// The copy doesn't open under the vault's key. About the copy, never
    /// about the key: the key just opened the vault itself.
    #[error("the copy doesn't open under the vault's key")]
    VaultKeyRefused,
    /// The engine was closed (the vault locked) while it ran.
    #[error("the engine is closed")]
    Closed,
    /// The merge gave up because the vault's own mirror kept changing under
    /// it: another connection committed between the projection and the write
    /// lock, repeatedly, so merging would have rebuilt the vault from a stale
    /// view. Nothing was written. Transient — the head is left pending for a
    /// later round to retry, and the peer isn't charged for it.
    #[error("the vault kept changing under the merge")]
    MirrorMoved,
    #[error("the merge failed ({0:?})")]
    Failed(FailureCode),
}

/// An unlocked vault's engine.
///
/// The core calls these from its blocking pool, one at a time per vault.
pub trait VaultEngine: Send + Sync {
    /// Called once, when the engine is attached. From then on the engine
    /// reports through `tap` every vault file it writes, ingests from disk
    /// or adopts, with the hash of the exact bytes.
    fn subscribe_persistence(&self, tap: PersistenceTap);

    /// Merges the peer copy at `copy`, written by device `owner`, under the
    /// vault's key factors. An engine may answer a copy it remembers merging
    /// [`IngestOutcome::NoChange`] without opening it, unless `must_open`:
    /// then an `Ok` also shows that the copy opens under `key`.
    ///
    /// # Errors
    /// [`IngestError`].
    fn ingest_peer(
        &self,
        owner: DeviceId,
        copy: &Path,
        key: &VaultKey,
        must_open: bool,
    ) -> Result<Ingested, IngestError>;

    /// Adopts the KDF settings of the peer copy at `copy`, written by device
    /// `owner`, which the user has approved (or the core marked to adopt
    /// without asking): the copy merges, and the vault's own file at
    /// `vault_file` is saved under the copy's KDF settings, which the vault
    /// then keeps. The approval covers exactly the settings `approved`
    /// names, the ones the user was shown, judged `judged` against the
    /// vault's settings then: a copy carrying any others, or a vault whose
    /// settings have changed since so the judgement would differ, is
    /// refused with [`IngestError::KdfChange`] (carrying the judgement
    /// now) before anything derives. The save is reported through the tap
    /// like any other. The client calls this (through
    /// [`SyncService::adopt_peer_kdf`](crate::SyncService::adopt_peer_kdf))
    /// from inside its own file-write funnel, since it ends by writing the
    /// vault file. The save's temporary file goes in `save_temp_dir`, on the
    /// vault file's volume, or beside the vault file when that is `None`.
    ///
    /// # Errors
    /// [`IngestError`].
    #[allow(clippy::too_many_arguments)]
    fn adopt_peer_kdf(
        &self,
        owner: DeviceId,
        copy: &Path,
        approved: KdfCostId,
        judged: &KdfBounds,
        key: &VaultKey,
        vault_file: &Path,
        save_temp_dir: Option<&Path>,
    ) -> Result<Ingested, IngestError>;
}
