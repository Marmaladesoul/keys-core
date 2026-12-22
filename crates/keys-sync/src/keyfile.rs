//! Whether a vault opens with a keyfile, from the client's key provider.
//!
//! A synced copy is held by devices and relays that must not be able to
//! guess it open, so only a vault with a keyfile syncs: one that opens
//! without isn't published ([`crate::PublishStatus::KeyfileRequired`]),
//! given a document or a ticket, or indexed
//! ([`VerbError::KeyfileRequired`]). While the provider can't say, only
//! giving it a document goes ahead, since nothing is published there until
//! it can.

use std::sync::Arc;
use std::time::Duration;

use crate::foreign::{Called, Gate, Trait};
use crate::host::{KeyError, VaultKeyProvider};
use crate::ids::VaultId;
use crate::index::KeyfileKey;
use crate::service::VerbError;

/// Asks the key provider for vaults' keyfile keys, through the gate that
/// bounds every call out of the core.
pub(crate) struct KeyfileKeys {
    pub(crate) keys: Arc<dyn VaultKeyProvider>,
    pub(crate) gate: Gate,
    pub(crate) timeout: Duration,
}

impl KeyfileKeys {
    /// `vault`'s keyfile key, or `None` if it opens without a keyfile.
    pub(crate) async fn of(&self, vault: &VaultId) -> Result<Option<KeyfileKey>, VerbError> {
        let keys = Arc::clone(&self.keys);
        let asked = vault.clone();
        match self
            .gate
            .call_when_free(Some(vault), Trait::Keys, self.timeout, move || {
                keys.keyfile_key(&asked)
            })
            .await
        {
            Called::Done(Ok(key)) => Ok(key),
            Called::Done(Err(KeyError::NotFound | KeyError::Failed(_))) => {
                Err(VerbError::KeyFactorsUnusable)
            }
            Called::Done(Err(KeyError::Locked))
            | Called::TimedOut
            | Called::Busy
            | Called::Panicked => Err(VerbError::KeyUnavailable),
        }
    }

    /// Refuses a vault that isn't known to open with a keyfile: a ticket
    /// lets another device read what its document already holds.
    ///
    /// # Errors
    /// [`VerbError::KeyfileRequired`] for one that opens without; as
    /// [`Self::of`] while that can't be told.
    pub(crate) async fn require_one(&self, vault: &VaultId) -> Result<(), VerbError> {
        match self.of(vault).await? {
            Some(_) => Ok(()),
            None => Err(VerbError::KeyfileRequired),
        }
    }

    /// Refuses a vault known to open without a keyfile: none is given a
    /// document. One whose keyfile can't be told now isn't refused, since a
    /// round publishes nothing until it can be told.
    ///
    /// # Errors
    /// [`VerbError::KeyfileRequired`].
    pub(crate) async fn refuse_without_one(&self, vault: &VaultId) -> Result<(), VerbError> {
        match self.of(vault).await {
            Ok(None) => Err(VerbError::KeyfileRequired),
            Ok(Some(_)) | Err(_) => Ok(()),
        }
    }
}
