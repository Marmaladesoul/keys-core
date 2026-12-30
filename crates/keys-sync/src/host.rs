//! What only the platform can do, as four traits the client implements.
//!
//! All four are required: there is no way to construct the core without
//! them, so an unset hook can't fail silently.
//!
//! # Calling rules, and what the core does if they're broken
//!
//! The core calls these from its blocking pool, never from its actor, with
//! a timeout per call and at most one call outstanding per vault per trait.
//! A method must not block on the client's main thread or call back into
//! the core synchronously; but if one does, or never returns, the cost is
//! that vault's calls timing out (a problem in its status), not the whole
//! service. Observer methods are notifications only: the client re-reads
//! status on its own thread.

use std::fmt;
use std::sync::Arc;

use keys_pairing::DeviceSyncKeys;
use keys_pairing::vault_seal::KEYFILE_KEY_BYTES;
use zeroize::Zeroizing;

use crate::activity::SyncActivity;
use crate::ids::VaultId;
use crate::transport::NodeSecret;

/// A client-defined failure code. The core reports it back as a number in
/// the problem it raises and never as text, so a platform message (which
/// can name a path) can't leave through status or activity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FailureCode(pub u32);

/// A vault file as read, in one read.
pub struct VaultFileSnapshot {
    pub bytes: Vec<u8>,
    /// The file's modification time in milliseconds since the Unix epoch:
    /// a hint for "maybe changed", never evidence of what the file holds.
    pub mtime_ms: i64,
    pub size: u64,
}

impl fmt::Debug for VaultFileSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultFileSnapshot")
            .field("bytes", &format_args!("<{} bytes>", self.bytes.len()))
            .field("mtime_ms", &self.mtime_ms)
            .field("size", &self.size)
            .finish()
    }
}

/// Why a vault file couldn't be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FileError {
    /// It isn't there, or isn't local (a cloud placeholder not downloaded).
    #[error("the vault file isn't available")]
    Unavailable,
    /// The platform refused access.
    #[error("access to the vault file was denied")]
    Denied,
    #[error("the vault file couldn't be read ({0:?})")]
    Failed(FailureCode),
}

/// Reads vault files. Implementations read safely for the platform (file
/// coordination, sandbox scope); the core only ever reads.
pub trait VaultFiles: Send + Sync {
    /// The vault's file, read once.
    ///
    /// # Errors
    /// [`FileError`].
    fn read(&self, vault: &VaultId) -> Result<VaultFileSnapshot, FileError>;
}

/// A vault's key factors.
pub struct VaultKey {
    pub password: Zeroizing<Vec<u8>>,
    pub keyfile: Option<Zeroizing<Vec<u8>>>,
}

impl fmt::Debug for VaultKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VaultKey(…)")
    }
}

/// Why a vault key isn't available.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    /// Not now: the store is locked, or reading it would need the user. The
    /// core retries later; it never asks for UI.
    #[error("the vault key is locked")]
    Locked,
    /// No key is saved for this vault.
    #[error("no key is saved for the vault")]
    NotFound,
    #[error("the vault key couldn't be read ({0:?})")]
    Failed(FailureCode),
}

/// Hands the core a vault's key when a merge is about to run, and says
/// whether the vault has a keyfile, without which it isn't synced.
pub trait VaultKeyProvider: Send + Sync {
    /// The vault's key factors. Must answer [`KeyError::Locked`] rather than
    /// show UI, so a sync step can never raise a prompt.
    ///
    /// # Errors
    /// [`KeyError`].
    fn vault_key(&self, vault: &VaultId) -> Result<VaultKey, KeyError>;

    /// The key the vault's keyfile gives (the 32 bytes a KDBX composite key
    /// takes from it), or `None` if the vault opens without a keyfile. The
    /// same factors as [`Self::vault_key`], under the same rule: never UI.
    ///
    /// The core publishes a vault only on `Some` here, and takes the answer
    /// as describing the vault's file as it now is: it can't tell from the
    /// file's bytes. So a client that takes a vault's keyfile away answers
    /// `None` from before the file is saved without it.
    ///
    /// # Errors
    /// [`KeyError`]: [`KeyError::Failed`] for a keyfile that can't be read
    /// as one.
    fn keyfile_key(
        &self,
        vault: &VaultId,
    ) -> Result<Option<Zeroizing<[u8; KEYFILE_KEY_BYTES]>>, KeyError>;
}

/// Why an identity couldn't be read or stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IdentityError {
    /// The store can't be read now (before the device's first unlock, or
    /// while its screen is locked). The core retries; it never mints a new
    /// identity on this answer.
    #[error("the identity store is locked")]
    Locked,
    #[error("the identity store failed ({0:?})")]
    Failed(FailureCode),
}

/// Where this device's sync identity lives: its node secret, and the
/// device signing keys its account enrolment certifies.
pub trait SyncIdentityStore: Send + Sync {
    /// The node secret, or `None` if this device has never had one. Only
    /// `Ok(None)` lets the core make a new one.
    ///
    /// # Errors
    /// [`IdentityError`].
    fn load(&self) -> Result<Option<NodeSecret>, IdentityError>;

    /// Keeps a node secret the core just made.
    ///
    /// # Errors
    /// [`IdentityError`].
    fn store(&self, secret: &NodeSecret) -> Result<(), IdentityError>;

    /// This device's signing and relay keys, or `None` if it isn't enrolled
    /// in an account yet. The core never makes these: enrolment does.
    ///
    /// # Errors
    /// [`IdentityError`].
    fn device_keys(&self) -> Result<Option<Arc<DeviceSyncKeys>>, IdentityError>;
}

/// Told when something changed. Fire and forget: the core doesn't wait on
/// it, and calls it from its blocking pool, coalesced.
pub trait SyncObserver: Send + Sync {
    /// The status of `vault` changed, or (for `None`) the node's or the
    /// account's: re-read it. Called only when something changed, never on
    /// a schedule: a client that must try something again later (a verb
    /// that answered [`VerbError::VaultBusy`](crate::VerbError::VaultBusy),
    /// say) keeps its own timer.
    fn status_changed(&self, vault: Option<VaultId>);

    /// Something happened worth a line in the client's sync log.
    fn activity(&self, activity: SyncActivity);
}

/// The client's four traits together.
#[derive(Clone)]
pub struct SyncHost {
    pub files: Arc<dyn VaultFiles>,
    pub keys: Arc<dyn VaultKeyProvider>,
    pub identity: Arc<dyn SyncIdentityStore>,
    pub observer: Arc<dyn SyncObserver>,
}

impl fmt::Debug for SyncHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SyncHost")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_and_files_never_print() {
        let key = VaultKey {
            password: Zeroizing::new(b"hunter2".to_vec()),
            keyfile: Some(Zeroizing::new(b"keyfile-bytes".to_vec())),
        };
        let printed = format!("{key:?}");
        assert!(!printed.contains("hunter2") && !printed.contains("keyfile-bytes"));

        let file = VaultFileSnapshot {
            bytes: b"vault-ciphertext".to_vec(),
            mtime_ms: 1,
            size: 16,
        };
        assert!(!format!("{file:?}").contains("ciphertext"));

        let secret = NodeSecret::new(Zeroizing::new(b"node-secret".to_vec()));
        assert!(!format!("{secret:?}").contains("node-secret"));
    }
}
