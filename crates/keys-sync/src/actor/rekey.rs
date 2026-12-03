//! The actor's part in taking up a re-key ([`crate::rekey`]): opening the
//! new keyfile's key sealed to this device, and, once the key provider
//! gives that key, joining the vault's new document with the ticket sealed
//! beside it in the same record.

use std::collections::BTreeSet;
use std::sync::Arc;

use keys_account::DeviceEnrolment;
use keys_account::fleet::{FleetRead, FleetVault, OpenedSecrets, SecretsRefused};
use keys_pairing::keys::PUBLIC_KEY_BYTES;

use super::{Actor, Input, Reply, Request};
use crate::ids::{AuthorId, DocId, VaultId};
use crate::index::KeyfileKey;
use crate::rekey::{REKEY_MARK_KEYS, RekeyRefused, RekeyedVault, rekey_mark_hash};
use crate::service::VerbError;
use crate::transport::{EntryQuery, Transport, TransportBinder, TransportError};

/// The authors that marked a re-keyed vault's old document for one new
/// document ([`crate::rekey::rekey_mark`]), as one listing of it found.
pub(crate) struct RekeyMarked {
    old_doc: DocId,
    new_doc: DocId,
    authors: BTreeSet<[u8; PUBLIC_KEY_BYTES]>,
}

/// What to list of a re-keyed vault's old document: the marks for the
/// document the account now indexes the vault at, by any current device.
struct MarksToList<T> {
    transport: Arc<T>,
    old_doc: DocId,
    new_doc: DocId,
    authors: Vec<AuthorId>,
    timeout: std::time::Duration,
}

impl<T: Transport> MarksToList<T> {
    /// The authors whose newest mark on the old document is for the new
    /// one: an entry names its content by hash, so a mark is checked
    /// without fetching it.
    async fn list(self) -> Result<RekeyMarked, VerbError> {
        let query = EntryQuery {
            authors: self.authors,
            keys: REKEY_MARK_KEYS,
        };
        let entries = tokio::time::timeout(
            self.timeout,
            self.transport.list_entries(self.old_doc, query),
        )
        .await
        .unwrap_or(Err(TransportError::Failed))
        .map_err(VerbError::Transport)?;
        let mark = rekey_mark_hash(self.new_doc);
        Ok(RekeyMarked {
            old_doc: self.old_doc,
            new_doc: self.new_doc,
            authors: entries
                .into_iter()
                .filter(|entry| entry.hash == mark)
                .map(|entry| entry.author.0)
                .collect(),
        })
    }
}

impl<B: TransportBinder> Actor<B> {
    /// The new keyfile's key sealed to this device; see
    /// [`crate::SyncService::rekeyed_keyfile`]. First the marks on the
    /// vault's old document.
    pub(super) fn rekeyed_keyfile(&mut self, request: RekeyedVault, reply: Reply<KeyfileKey>) {
        let marks = match self.marks_to_list(&request) {
            Ok(marks) => marks,
            Err(e) => {
                let _ = reply.send(Err(e));
                return;
            }
        };
        let me = self.me.clone();
        tokio::spawn(async move {
            match marks.list().await {
                Ok(marked) => Self::send(
                    &me,
                    Input::RekeyedKeyfileMarked {
                        request: Box::new(request),
                        marked,
                        reply,
                    },
                ),
                Err(e) => {
                    let _ = reply.send(Err(e));
                }
            }
        });
    }

    /// The new keyfile's key sealed to this device, by a sealer `marked`
    /// vouches for.
    pub(super) fn rekeyed_keyfile_marked(
        &mut self,
        request: &RekeyedVault,
        marked: &RekeyMarked,
        reply: Reply<KeyfileKey>,
    ) {
        let opened = self.read_to_take_up().and_then(|read| {
            let vault = self.rekey_in(&read, &request.vault)?;
            Ok(self.sealed_secrets(&read, vault, request, marked)?.keyfile_key)
        });
        let _ = reply.send(opened);
    }

    /// Takes up a re-key; see [`crate::SyncService::take_up_rekey`]. First
    /// the marks on the vault's old document, then the vault's keyfile key
    /// from the key provider.
    pub(super) fn take_up_rekey(&mut self, request: RekeyedVault, reply: Reply<DocId>) {
        let marks = match self.marks_to_list(&request) {
            Ok(marks) => marks,
            Err(e) => {
                let _ = reply.send(Err(e));
                return;
            }
        };
        let me = self.me.clone();
        let keys = self.keyfile_keys();
        tokio::spawn(async move {
            let asked = async {
                let marked = marks.list().await?;
                let keyfile_key = keys.of(&request.vault).await?;
                Ok::<_, VerbError>((marked, keyfile_key))
            }
            .await;
            match asked {
                Ok((marked, keyfile_key)) => Self::send(
                    &me,
                    Input::RekeyKeyfile {
                        request: Box::new(request),
                        marked,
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
        marked: &RekeyMarked,
        keyfile_key: Option<&KeyfileKey>,
        reply: Reply<DocId>,
    ) {
        let planned = (|| {
            let read = self.read_to_take_up()?;
            let vault = self.rekey_in(&read, &request.vault)?;
            let sealed = self.sealed_secrets(&read, vault, request, marked)?;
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

    /// What to list of `request`'s vault's old document to take up its
    /// re-key: refused as the take-up itself would be until there is a
    /// re-key to take up, and while the node, which lists it, isn't running.
    fn marks_to_list(
        &mut self,
        request: &RekeyedVault,
    ) -> Result<MarksToList<B::Transport>, VerbError> {
        self.node_ready()?;
        let read = self.read_to_take_up()?;
        let vault = self.rekey_in(&read, &request.vault)?;
        let (transport, _) = self.enrolled().ok_or(VerbError::NotEnrolled)?;
        let old_doc = self
            .synced_doc(&request.vault)
            .ok_or(RekeyRefused::NotMovedOn)?;
        Ok(MarksToList {
            transport,
            old_doc,
            new_doc: DocId(vault.doc_id),
            authors: read
                .view
                .devices
                .iter()
                .map(|device| AuthorId(device.enrolment.author_id()))
                .collect(),
            timeout: self.config.tunables.transport_call_timeout,
        })
    }

    /// The new document's ticket and the new keyfile's key sealed to this
    /// device for `vault` at its current epoch in `read`, opened together
    /// from one record whose ticket gives write access to the epoch's
    /// document, sealed by this device or by one whose author `marked`
    /// says marked the document this device syncs the vault on for that
    /// one. Writing there takes that document's ticket, which the fleet
    /// gives only the vault's holders; whoever holds the account identity
    /// key can sign an epoch, so the epoch alone doesn't say the re-key is
    /// a holder's. Marks listed for other documents (the vault moved on
    /// again, or was taken up, since) vouch for nobody.
    fn sealed_secrets(
        &self,
        read: &FleetRead,
        vault: &FleetVault,
        request: &RekeyedVault,
        marked: &RekeyMarked,
    ) -> Result<OpenedSecrets, VerbError> {
        let (transport, device) = self.enrolled().ok_or(VerbError::NotEnrolled)?;
        self.enrolment_in(read).ok_or(VerbError::NotEnrolled)?;
        let me = device.signing_public_key();
        let marks_hold = self.synced_doc(&request.vault) == Some(marked.old_doc)
            && DocId(vault.doc_id) == marked.new_doc;
        let held = |sealer: &DeviceEnrolment| {
            sealer.device_id() == me
                || (marks_hold && marked.authors.contains(&sealer.author_id()))
        };
        vault
            .open_secrets(
                &read.view.devices,
                &device,
                &request.vault_key,
                |ticket| transport.write_ticket_document(ticket).map(|doc| doc.0),
                held,
            )
            .map_err(|refused| {
                match refused {
                    SecretsRefused::NothingOpens => RekeyRefused::NotSealedHere,
                    SecretsRefused::SealerNotHeld => RekeyRefused::SealerNotHeld,
                    SecretsRefused::SealersDisagree => RekeyRefused::SealersDisagree,
                }
                .into()
            })
    }
}
