//! What a vault opens with, and whether that includes a keyfile, from the
//! client's key provider.
//!
//! A synced copy is held by devices and relays that must not be able to
//! guess it open, so only a vault with a keyfile syncs: one that opens
//! without isn't published ([`crate::PublishStatus::KeyfileRequired`]),
//! given a document or a ticket, or indexed
//! ([`VerbError::KeyfileRequired`]). While the provider can't say, only
//! giving it a document goes ahead, since nothing is published there until
//! it can.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use zeroize::Zeroizing;

use crate::foreign::{Called, Gate, Trait};
use crate::host::{KeyError, VaultKeyProvider};
use crate::ids::VaultId;
use crate::index::KeyfileKey;
use crate::service::VerbError;

/// What a vault this device holds opens with, as the key provider gives it.
/// No `Debug`: both are secret.
pub(crate) struct HeldFactors {
    pub(crate) keyfile_key: KeyfileKey,
    pub(crate) password: Zeroizing<Vec<u8>>,
}

/// What a vault opens with at its epoch in the account, as sealed to this
/// device: what the client changes its own copy to.
pub struct SealedFactors {
    /// The keyfile's key: itself a keyfile the vault opens with.
    pub keyfile_key: KeyfileKey,
    /// The master password, or `None` where no record of it that opens has
    /// reached this device: the copy keeps the password it has.
    pub password: Option<Zeroizing<Vec<u8>>>,
}

impl fmt::Debug for SealedFactors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SealedFactors(…)")
    }
}

/// Asks the key provider what vaults open with, through the gate that
/// bounds every call out of the core.
pub(crate) struct KeyfileKeys {
    pub(crate) keys: Arc<dyn VaultKeyProvider>,
    pub(crate) gate: Gate,
    pub(crate) timeout: Duration,
}

impl KeyfileKeys {
    /// `vault`'s keyfile key, or `None` if it opens without a keyfile.
    pub(crate) async fn of(&self, vault: &VaultId) -> Result<Option<KeyfileKey>, VerbError> {
        self.ask(vault, |keys, vault| keys.keyfile_key(vault)).await
    }

    /// What `vault` opens with, or `None` if it opens without a keyfile.
    /// [`VerbError::KeyUnavailable`] for a vault the user has shut: the key
    /// provider has no password to give for it.
    pub(crate) async fn factors(&self, vault: &VaultId) -> Result<Option<HeldFactors>, VerbError> {
        self.ask(vault, |keys, vault| {
            let Some(keyfile_key) = keys.keyfile_key(vault)? else {
                return Ok(None);
            };
            let password = keys.vault_key(vault)?.password;
            Ok(Some(HeldFactors {
                keyfile_key,
                password,
            }))
        })
        .await
    }

    async fn ask<R: Send + 'static>(
        &self,
        vault: &VaultId,
        call: impl FnOnce(&dyn VaultKeyProvider, &VaultId) -> Result<R, KeyError> + Send + 'static,
    ) -> Result<R, VerbError> {
        let keys = Arc::clone(&self.keys);
        let asked = vault.clone();
        match self
            .gate
            .call_when_free(Some(vault), Trait::Keys, self.timeout, move || {
                call(&*keys, &asked)
            })
            .await
        {
            Called::Done(Ok(given)) => Ok(given),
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
