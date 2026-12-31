//! Changing a synced vault's master password, and following a change another
//! device made ([`keys_account::fleet::password_change`]).
//!
//! A change is written to the fleet document before any vault file changes,
//! and every device then changes its own file: the vault stays on its
//! document. The device that makes a change and each that follows it go
//! through the same steps, a follower with the password
//! [`crate::SyncService::current_password`] gives:
//!
//! 1. the client keeps the new password aside;
//! 2. [`crate::SyncService::change_password`] writes it in this device's own
//!    word;
//! 3. the client changes the vault file and what the key provider gives;
//! 4. [`crate::SyncService::take_part`] finds the two agree.
//!
//! **Nothing is published until they are known to agree.** That is found each
//! time the vault is opened, by [`crate::SyncService::take_part`] or
//! [`crate::SyncService::current_password`], and never stored. So this
//! device's last copy in the document stays one the others can open, whatever
//! changed the file's password and whenever this device was stopped.

use std::fmt;
use std::sync::Arc;

use keys_account::fleet::{CurrentPassword, PasswordRefused};
use keys_pairing::DeviceVaultKey;
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use crate::ids::VaultId;
use crate::service::VerbError;

/// What changing a vault's password takes: the vault, as the client's list
/// names it, this device's vault key (the app is unlocked), and the new
/// password.
pub struct ChangePassword {
    pub vault: VaultId,
    pub vault_key: Arc<DeviceVaultKey>,
    pub new_password: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for ChangePassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChangePassword")
            .field("vault", &self.vault)
            .finish_non_exhaustive()
    }
}

/// Why a vault's password can't be changed, or its current one given.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PasswordError {
    /// It can't be done as asked; nothing was written.
    #[error(transparent)]
    Refused(#[from] PasswordRefused),
    /// The verb failed; ask again.
    #[error(transparent)]
    Verb(#[from] VerbError),
}

/// What the actor is asked about a vault's password, and where the answer
/// goes.
pub(crate) enum PasswordAsked {
    /// Change it to this.
    Change(
        Zeroizing<Vec<u8>>,
        oneshot::Sender<Result<(), PasswordError>>,
    ),
    /// Say what it is.
    Current(oneshot::Sender<Result<CurrentPassword, PasswordError>>),
}

impl PasswordAsked {
    pub(crate) fn refuse(self, error: PasswordError) {
        match self {
            Self::Change(_, reply) => drop(reply.send(Err(error))),
            Self::Current(reply) => drop(reply.send(Err(error))),
        }
    }
}

/// Which vault it is asked about, and this device's vault key.
#[derive(Clone)]
pub(crate) struct PasswordOf {
    pub(crate) vault: VaultId,
    pub(crate) vault_key: Arc<DeviceVaultKey>,
}
