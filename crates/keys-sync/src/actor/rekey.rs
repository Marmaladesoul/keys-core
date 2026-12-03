//! The actor's part in taking up a re-key ([`crate::rekey`]): opening the
//! new keyfile's key sealed to this device, and, once the key provider
//! gives that key, joining the vault's new document with the ticket sealed
//! beside it in the same record.

use std::sync::Arc;

use keys_account::fleet::{FleetRead, FleetVault, KeyfileKeyRefused, OpenedSecrets};

use super::{Actor, Input, Reply, Request};
use crate::ids::{DocId, VaultId};
use crate::index::KeyfileKey;
use crate::rekey::{RekeyRefused, RekeyedVault};
use crate::service::VerbError;
use crate::transport::{Transport, TransportBinder};

impl<B: TransportBinder> Actor<B> {
    /// The new keyfile's key sealed to this device; see
    /// [`crate::SyncService::rekeyed_keyfile`].
    pub(super) fn rekeyed_keyfile(&mut self, request: &RekeyedVault, reply: Reply<KeyfileKey>) {
        let opened = self
            .node_ready()
            .and_then(|()| self.read_to_take_up())
            .and_then(|read| {
                let vault = self.rekey_in(&read, &request.vault)?;
                Ok(self.sealed_secrets(&read, vault, request)?.keyfile_key)
            });
        let _ = reply.send(opened);
    }

    /// Takes up a re-key; see [`crate::SyncService::take_up_rekey`]. First
    /// the vault's keyfile key, from the key provider.
    pub(super) fn take_up_rekey(&mut self, request: RekeyedVault, reply: Reply<DocId>) {
        let asked = (|| {
            self.node_ready()?;
            let read = self.read_to_take_up()?;
            let vault = self.rekey_in(&read, &request.vault)?;
            self.sealed_secrets(&read, vault, &request)?;
            Ok(())
        })();
        if let Err(e) = asked {
            let _ = reply.send(Err(e));
            return;
        }
        let me = self.me.clone();
        let keys = self.keyfile_keys();
        tokio::spawn(async move {
            match keys.of(&request.vault).await {
                Ok(keyfile_key) => Self::send(
                    &me,
                    Input::RekeyKeyfile {
                        request: Box::new(request),
                        keyfile_key,
                        reply,
                    },
                ),
                Err(e) => {
                    let _ = reply.send(Err(e));
                }
            }
        });
    }

    /// Joins the re-keyed vault's new document if the key provider's
    /// `keyfile_key` for it is the one sealed to this device there.
    pub(super) fn rekey_keyfile(
        &mut self,
        request: &RekeyedVault,
        keyfile_key: Option<&KeyfileKey>,
        reply: Reply<DocId>,
    ) {
        let planned = (|| {
            let read = self.read_to_take_up()?;
            let vault = self.rekey_in(&read, &request.vault)?;
            let sealed = self.sealed_secrets(&read, vault, request)?;
            if keyfile_key.is_none_or(|key| **key != *sealed.keyfile_key) {
                return Err(RekeyRefused::KeyfileNotRekeyed.into());
            }
            // A document ticket is printable ASCII.
            let ticket = String::from_utf8(sealed.ticket.to_vec())
                .map_err(|_| VerbError::from(RekeyRefused::NotSealedHere))?;
            let pairing = self
                .begin_pairing(&request.vault)
                .ok_or(VerbError::PairingInFlight)?;
            Ok((ticket, pairing))
        })();
        match planned {
            Ok((ticket, pairing)) => self.request(Request::Join {
                vault: request.vault.clone(),
                ticket,
                pairing,
                reply,
            }),
            Err(e) => {
                let _ = reply.send(Err(e));
            }
        }
    }

    /// The vault `read` indexes, by the id the client's list names `vault`
    /// by, on a document other than the one the list syncs it on, moved
    /// there on the word of a holder of that one: its epoch carries the
    /// proof, signed with the synced document's write secret.
    fn rekey_in<'r>(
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

    /// [`VerbError::NodeUnavailable`] while the node isn't running: the
    /// ticket a re-key seals is read through it.
    fn node_ready(&self) -> Result<(), VerbError> {
        self.node_unavailable()
            .map_or(Ok(()), |reason| Err(VerbError::NodeUnavailable(reason)))
    }

    /// The latest complete read, with this device's own writes in it, to
    /// take up a re-key from; refused, as fleet writes are, while the
    /// account may be moving to a new fleet document, since a read of the
    /// old one then may not say what the account keeps the vault at.
    fn read_to_take_up(&mut self) -> Result<Arc<FleetRead>, VerbError> {
        if let Some(refused) = self.fleet_write_refused() {
            return Err(refused);
        }
        self.read_to_move_from()
    }

    /// The new document's ticket and the new keyfile's key sealed to this
    /// device for `vault` at its current epoch in `read`, opened together
    /// from one record whose ticket gives write access to the epoch's
    /// document.
    fn sealed_secrets(
        &self,
        read: &FleetRead,
        vault: &FleetVault,
        request: &RekeyedVault,
    ) -> Result<OpenedSecrets, VerbError> {
        let (transport, device) = self.enrolled().ok_or(VerbError::NotEnrolled)?;
        self.enrolment_in(read).ok_or(VerbError::NotEnrolled)?;
        vault
            .open_secrets(&read.view.devices, &device, &request.vault_key, |ticket| {
                transport.write_ticket_document(ticket).map(|doc| doc.0)
            })
            .map_err(|refused| {
                match refused {
                    KeyfileKeyRefused::NothingOpens => RekeyRefused::NotSealedHere,
                    KeyfileKeyRefused::SealersDisagree => RekeyRefused::SealersDisagree,
                }
                .into()
            })
    }
}
