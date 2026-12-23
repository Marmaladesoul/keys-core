//! A first copy: a device that syncs a vault's document with no copy of the
//! vault of its own (one the vault was switched on for, [`crate::switch`])
//! takes the vault up from a peer's copy on the document
//! ([`crate::SyncService::first_copy`]).
//!
//! The core never writes a vault file, and a round fetches a peer's copy
//! only to merge it into an attached engine, which needs a file. So while
//! no engine is attached, each round keeps, in memory only, the peers'
//! copies it found due: those whose signed head it accepted and whose copy
//! the document offers, from devices the roster still names. A first copy
//! tries them newest head first (a head's sequence is a signing-time
//! counter, so roughly comparable across devices), another account's after
//! the account's own, and those from devices an earlier call skipped after
//! the rest, so the copy kept may not be the newest: the rounds that follow
//! merge any newer one. It fetches the copy, checks it against the size and
//! hash its head signs, and asks the client's [`CopyOpener`] whether it opens with
//! the vault's key factors from the key provider (the password the user
//! gave and the keyfile sealed to this device). The first that opens is
//! handed back for the client to keep as its vault file. One that doesn't
//! is skipped, and every skip is counted: in what is handed back, and, when
//! none is taken, in [`FirstCopyRefused::NoneTaken`].
//!
//! Taking a first copy proves nothing on its own: once the client attaches
//! its engine to the file, the next round merges the head the copy came
//! from (the vault doesn't change) like any peer's copy, and that merge is
//! what lets this device publish (KNOWN-SECURITY-LIMITATIONS.md §5).

use std::cmp::Reverse;
use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};

use crate::config::Tunables;
use crate::foreign::{Called, Gate, Trait};
use crate::host::{KeyError, VaultKey, VaultKeyProvider};
use crate::ids::{ContentHash, DocId, VaultId};
use crate::round::{DueCopy, Source, bounded};
use crate::service::VerbError;
use crate::transport::{EntryRef, Transport, TransportError};
use keys_account::vault_head::VAULT_COPY_KEY;

/// Opens a peer's copy of a vault, to tell whether it is one this device
/// can keep. The client implements it: the core reads no vault format.
pub trait CopyOpener: Send + Sync {
    /// Whether `copy`, a vault file's bytes, opens with `key`. Called off
    /// the async runtime, as opening may derive the key (seconds); refuse
    /// a key derivation costlier than the client would run unasked before
    /// deriving.
    fn open(&self, copy: &[u8], key: &VaultKey) -> CopyOpens;
}

/// What a peer's copy did when opened with the vault's key factors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyOpens {
    Opens,
    /// The key factors don't open it: a wrong password or keyfile, or
    /// damage that can't be told from one.
    KeyRefused,
    /// Its key derivation costs more than the client runs without asking
    /// the user, so it wasn't tried.
    KdfPastCeiling,
    /// It isn't a vault file the client reads, or is damaged.
    Unreadable,
    /// The key factors themselves can't be used (a keyfile that can't be
    /// read): no copy would open, so none more is tried.
    KeyFactorsUnusable,
}

/// The peers' copies a first copy skipped, by why.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CopiesSkipped {
    /// The copy couldn't be fetched: no peer that holds it answered.
    pub unreachable: u32,
    /// The copy fetched isn't the size or hash its signed head names, or
    /// the document records more bytes for it than the head signs.
    pub mismatched: u32,
    pub key_refused: u32,
    pub kdf_past_ceiling: u32,
    pub unreadable: u32,
    /// Not tried: one call tries at most as many copies as a round fetches
    /// ([`crate::Tunables::max_copies_per_round`]).
    pub untried: u32,
}

/// A peer's copy of the vault that opens with the vault's key factors.
pub struct FirstCopy {
    /// The vault file's bytes.
    pub copy: Vec<u8>,
    /// The copies skipped before this one.
    pub skipped: CopiesSkipped,
}

impl fmt::Debug for FirstCopy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FirstCopy")
            .field("bytes", &self.copy.len())
            .field("skipped", &self.skipped)
            .finish()
    }
}

/// Why no first copy was taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FirstCopyRefused {
    /// An engine is attached to the vault: the device has a copy of its
    /// own, which the rounds merge peers' copies into.
    #[error("the vault has a copy of its own")]
    HasCopy,
    /// A first copy of the vault is already being taken.
    #[error("a first copy of the vault is already being taken")]
    InFlight,
    /// No round has found a peer's copy due yet. Ask again after a round:
    /// the vault's status counts the copies waiting
    /// ([`crate::MergeStatus::PendingUnlock`]).
    #[error("no peer's copy is offered yet")]
    NoneOffered,
    /// Every copy offered was skipped, for the reasons counted.
    #[error("no offered copy could be taken ({0:?})")]
    NoneTaken(CopiesSkipped),
}

/// Marks a vault's first copy in flight while it is held, so only one runs
/// at a time.
///
/// It also remembers the devices whose copies earlier calls skipped, so a
/// call tries theirs last: the per-call bound then moves on through every
/// device offering a copy rather than retrying the same newest ones, even
/// where those devices publish new copies between calls. Another account's
/// devices are remembered as that account, which can list new ones between
/// calls.
#[derive(Debug, Default)]
pub(crate) struct InFlight {
    running: Arc<AtomicBool>,
    skipped: Arc<Mutex<BTreeSet<Source>>>,
}

impl InFlight {
    /// Claims the vault's first copy, unless one is already in flight.
    pub(crate) fn claim(&self) -> Option<Claimed> {
        (!self.running.swap(true, Ordering::AcqRel)).then(|| Claimed {
            running: Arc::clone(&self.running),
            skipped: Arc::clone(&self.skipped),
        })
    }
}

/// A claimed first copy, released when dropped.
pub(crate) struct Claimed {
    running: Arc<AtomicBool>,
    skipped: Arc<Mutex<BTreeSet<Source>>>,
}

impl Claimed {
    /// Whose copies earlier calls skipped.
    fn skipped(&self) -> std::sync::MutexGuard<'_, BTreeSet<Source>> {
        self.skipped.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for Claimed {
    fn drop(&mut self) {
        self.running.store(false, Ordering::Release);
    }
}

/// What a first copy works from, taken from the actor.
pub(crate) struct Taking<T: Transport> {
    pub(crate) vault: VaultId,
    pub(crate) doc: DocId,
    pub(crate) transport: Arc<T>,
    pub(crate) keys: Arc<dyn VaultKeyProvider>,
    pub(crate) gate: Gate,
    pub(crate) tunables: Tunables,
    pub(crate) due: Vec<DueCopy>,
    pub(crate) opener: Arc<dyn CopyOpener>,
    /// Held until the first copy is done.
    pub(crate) claimed: Claimed,
}

/// Why one copy was skipped.
#[derive(Clone, Copy)]
enum Skip {
    Unreachable,
    Mismatched,
    KeyRefused,
    KdfPastCeiling,
    Unreadable,
}

impl CopiesSkipped {
    fn count(&mut self, skip: Skip) {
        let counter = match skip {
            Skip::Unreachable => &mut self.unreachable,
            Skip::Mismatched => &mut self.mismatched,
            Skip::KeyRefused => &mut self.key_refused,
            Skip::KdfPastCeiling => &mut self.kdf_past_ceiling,
            Skip::Unreadable => &mut self.unreadable,
        };
        *counter += 1;
    }
}

/// What came of trying one copy.
enum Tried {
    Opens(Vec<u8>),
    Skipped(Skip),
}

/// Takes the newest due copy that checks out and opens.
pub(crate) async fn take<T: Transport>(mut taking: Taking<T>) -> Result<FirstCopy, VerbError> {
    if taking.due.is_empty() {
        return Err(FirstCopyRefused::NoneOffered.into());
    }
    // Those whose copies an earlier call skipped go last; then the account's
    // own devices first, as another account picks its own sequences; then
    // newest first, for the freshest start; a tie goes by device, so the
    // order is the same each time. Once everyone offering a copy has been
    // skipped, a new pass starts, so none is left untried for good (a copy
    // refused when the password was mistyped is reached again).
    let skipped_before = {
        let mut skipped = taking.claimed.skipped();
        let due = &taking.due;
        skipped.retain(|source| due.iter().any(|d| d.source == *source));
        if due.iter().all(|d| skipped.contains(&d.source)) {
            skipped.clear();
        }
        skipped.clone()
    };
    taking.due.sort_by_key(|due| {
        (
            skipped_before.contains(&due.source),
            matches!(due.source, Source::Account(_)),
            Reverse(due.sequence),
            due.device,
        )
    });
    let mut skipped = CopiesSkipped::default();
    for (tried, due) in taking.due.iter().enumerate() {
        if tried >= taking.tunables.max_copies_per_round {
            // Each copy tried may cost a fetch and a derive.
            skipped.untried = u32::try_from(taking.due.len() - tried).unwrap_or(u32::MAX);
            break;
        }
        match try_copy(&taking, due).await? {
            Tried::Opens(copy) => {
                // Should keeping it fail, its device comes first again.
                taking.claimed.skipped().remove(&due.source);
                return Ok(FirstCopy { copy, skipped });
            }
            Tried::Skipped(skip) => {
                taking.claimed.skipped().insert(due.source.clone());
                skipped.count(skip);
            }
        }
    }
    Err(FirstCopyRefused::NoneTaken(skipped).into())
}

/// Fetches one due copy, checks it against its head and opens it. An error
/// ends the first copy: the node is gone, or the key can't be had or used.
async fn try_copy<T: Transport>(taking: &Taking<T>, due: &DueCopy) -> Result<Tried, VerbError> {
    let t = &taking.tunables;
    let copy = match bounded(
        t,
        taking.transport.fetch(
            taking.doc,
            EntryRef {
                author: due.author,
                key: VAULT_COPY_KEY.to_vec(),
                writer: due.writer,
            },
            due.copy,
            due.size.min(t.max_copy_bytes),
        ),
    )
    .await
    {
        Ok(copy) => copy,
        Err(TransportError::NodeLost) => {
            return Err(VerbError::Transport(TransportError::NodeLost));
        }
        // The head signed a size within the cap: the document records more
        // for the copy than its head signs.
        Err(TransportError::ContentTooLarge) => return Ok(Tried::Skipped(Skip::Mismatched)),
        Err(_) => return Ok(Tried::Skipped(Skip::Unreachable)),
    };
    if u64::try_from(copy.len()).ok() != Some(due.size) || ContentHash::of(&copy) != due.copy {
        return Ok(Tried::Skipped(Skip::Mismatched));
    }
    // Asked for only once a copy has checked out, and dropped as soon as
    // the copy is opened.
    let key = vault_key(taking).await?;
    let opener = Arc::clone(&taking.opener);
    let verdict = tokio::task::spawn_blocking(move || {
        let opens = opener.open(&copy, &key);
        drop(key);
        (opens, copy)
    })
    .await;
    Ok(match verdict {
        Ok((CopyOpens::Opens, copy)) => Tried::Opens(copy),
        Ok((CopyOpens::KeyRefused, _)) => Tried::Skipped(Skip::KeyRefused),
        Ok((CopyOpens::KdfPastCeiling, _)) => Tried::Skipped(Skip::KdfPastCeiling),
        Ok((CopyOpens::KeyFactorsUnusable, _)) => return Err(VerbError::KeyFactorsUnusable),
        // An opener that panicked on a peer's bytes couldn't read them.
        Ok((CopyOpens::Unreadable, _)) | Err(_) => Tried::Skipped(Skip::Unreadable),
    })
}

/// The vault's key factors, through the gate that bounds every call out of
/// the core.
async fn vault_key<T: Transport>(taking: &Taking<T>) -> Result<VaultKey, VerbError> {
    let keys = Arc::clone(&taking.keys);
    let vault = taking.vault.clone();
    match taking
        .gate
        .call_when_free(
            Some(&taking.vault),
            Trait::Keys,
            taking.tunables.foreign_call_timeout,
            move || keys.vault_key(&vault),
        )
        .await
    {
        Called::Done(Ok(key)) => Ok(key),
        Called::Done(Err(KeyError::NotFound | KeyError::Failed(_))) => {
            Err(VerbError::KeyFactorsUnusable)
        }
        Called::Done(Err(KeyError::Locked))
        | Called::Busy
        | Called::TimedOut
        | Called::Panicked => Err(VerbError::KeyUnavailable),
    }
}
