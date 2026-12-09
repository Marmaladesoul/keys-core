//! The actor's part in taking up a re-key ([`crate::rekey`]): which vault
//! the account moved, and why its secrets don't open. The take-up itself
//! is [`super::take_up`]'s.

use keys_account::fleet::{FleetRead, FleetVault, KeyfileKeyRefused};
use keys_pairing::vault_seal::KEYFILE_KEY_BYTES;

use super::Actor;
use crate::ids::VaultId;
use crate::rekey::RekeyRefused;
use crate::service::VerbError;
use crate::transport::TransportBinder;

impl<B: TransportBinder> Actor<B> {
    /// The vault `read` indexes, by the id the client's list names `vault`
    /// by, on a document other than the one the list syncs it on, which
    /// the account says it moved there from that one
    /// ([`FleetVault::claims_moved_from`]). With `held_key`, the key
    /// provider's keyfile key for the vault, the move must be proven under
    /// it ([`FleetVault::move_proven_from`]): what this device checks before
    /// it changes its copy to the new keyfile. Where the copy changed
    /// already, `held_key` is the new epoch's own key
    /// ([`FleetVault::commits_to`]), so asking again after a crash gives the
    /// same keyfile back. Without it (the old key may be gone), only the new
    /// key's commitment is checked, where the secrets are opened.
    pub(super) fn rekey_in<'r>(
        &self,
        read: &'r FleetRead,
        vault: &VaultId,
        held_key: Option<&[u8; KEYFILE_KEY_BYTES]>,
    ) -> Result<&'r FleetVault, RekeyRefused> {
        let doc = self.synced_doc(vault).ok_or(RekeyRefused::NotMovedOn)?;
        let moved = self
            .indexed_elsewhere(read, vault, doc)
            .ok_or(RekeyRefused::NotMovedOn)?;
        let proven = match held_key {
            Some(key) => {
                moved.move_proven_from(&doc.0, key)
                    || (moved.claims_moved_from(&doc.0) && moved.commits_to(key))
            }
            None => moved.claims_moved_from(&doc.0),
        };
        if !proven {
            return Err(RekeyRefused::MoveUnproven);
        }
        Ok(moved)
    }
}

/// Why a re-key's secrets can't be had, from why they didn't open.
pub(super) fn rekey_refused(refused: KeyfileKeyRefused) -> VerbError {
    match refused {
        KeyfileKeyRefused::NothingOpens => RekeyRefused::NotSealedHere,
    }
    .into()
}
