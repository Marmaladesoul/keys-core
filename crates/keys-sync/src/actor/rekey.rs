//! The actor's part in taking up a re-key ([`crate::rekey`]): which vault
//! the account moved, and why its secrets don't open. The take-up itself
//! is [`super::take_up`]'s.

use keys_account::fleet::{FleetRead, FleetVault, KeyfileKeyRefused};

use super::Actor;
use crate::ids::VaultId;
use crate::rekey::RekeyRefused;
use crate::service::VerbError;
use crate::transport::TransportBinder;

impl<B: TransportBinder> Actor<B> {
    /// The vault `read` indexes, by the id the client's list names `vault`
    /// by, on a document other than the one the list syncs it on, moved
    /// there on the word of a holder of that one: its epoch carries the
    /// proof, signed with the synced document's write secret.
    pub(super) fn rekey_in<'r>(
        &self,
        read: &'r FleetRead,
        vault: &VaultId,
    ) -> Result<&'r FleetVault, RekeyRefused> {
        let doc = self.synced_doc(vault).ok_or(RekeyRefused::NotMovedOn)?;
        let moved = self
            .indexed_elsewhere(read, vault, doc)
            .ok_or(RekeyRefused::NotMovedOn)?;
        if !moved.move_proven_from(&doc.0) {
            return Err(RekeyRefused::MoveUnproven);
        }
        Ok(moved)
    }
}

/// Why a re-key's secrets can't be had, from why they didn't open.
pub(super) fn rekey_refused(refused: KeyfileKeyRefused) -> VerbError {
    match refused {
        KeyfileKeyRefused::NothingOpens => RekeyRefused::NotSealedHere,
        KeyfileKeyRefused::SealersDisagree => RekeyRefused::SealersDisagree,
    }
    .into()
}
