//! The actor's part in taking up a re-key ([`crate::rekey`]): opening the
//! new keyfile's key sealed to this device, and, once the key provider
//! gives that key, joining the vault's new document with the ticket sealed
//! beside it.

use keys_account::fleet::{FleetRead, FleetVault, KeyfileKeyRefused};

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
        let opened = self.read_to_move_from().and_then(|read| {
            let vault = self.rekey_in(&read, &request.vault)?;
            self.sealed_keyfile_key(&read, vault, request)
        });
        let _ = reply.send(opened);
    }

    /// Takes up a re-key; see [`crate::SyncService::take_up_rekey`]. First
    /// the vault's keyfile key, from the key provider.
    pub(super) fn take_up_rekey(&mut self, request: RekeyedVault, reply: Reply<DocId>) {
        let asked = (|| {
            if let Some(reason) = self.node_unavailable() {
                return Err(VerbError::NodeUnavailable(reason));
            }
            let read = self.read_to_move_from()?;
            let vault = self.rekey_in(&read, &request.vault)?;
            self.sealed_keyfile_key(&read, vault, &request)?;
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
            let (transport, device) = self.enrolled().ok_or(VerbError::NotEnrolled)?;
            let read = self.read_to_move_from()?;
            let vault = self.rekey_in(&read, &request.vault)?;
            let sealed = self.sealed_keyfile_key(&read, vault, request)?;
            if keyfile_key.is_none_or(|key| **key != *sealed) {
                return Err(RekeyRefused::KeyfileNotRekeyed.into());
            }
            let ticket = vault
                .open_ticket(&read.view.devices, &device, |ticket| {
                    transport.write_ticket_document(ticket).map(|doc| doc.0)
                })
                .ok_or(RekeyRefused::NotSealedHere)?;
            // A document ticket is printable ASCII.
            let ticket = String::from_utf8(ticket.to_vec())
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
    /// by, on a document other than the one the list syncs it on.
    fn rekey_in<'r>(
        &self,
        read: &'r FleetRead,
        vault: &VaultId,
    ) -> Result<&'r FleetVault, RekeyRefused> {
        let doc = self.synced_doc(vault).ok_or(RekeyRefused::NotMovedOn)?;
        self.indexed_elsewhere(read, vault, doc)
            .ok_or(RekeyRefused::NotMovedOn)
    }

    /// The keyfile key sealed to this device for `vault` at its current
    /// epoch in `read`.
    fn sealed_keyfile_key(
        &self,
        read: &FleetRead,
        vault: &FleetVault,
        request: &RekeyedVault,
    ) -> Result<KeyfileKey, VerbError> {
        let me = self.enrolment_in(read).ok_or(VerbError::NotEnrolled)?;
        vault
            .open_keyfile_key(&read.view.devices, &me.device_id(), &request.vault_key)
            .map_err(|refused| {
                match refused {
                    KeyfileKeyRefused::NothingOpens => RekeyRefused::NotSealedHere,
                    KeyfileKeyRefused::SealersDisagree => RekeyRefused::SealersDisagree,
                }
                .into()
            })
    }
}
