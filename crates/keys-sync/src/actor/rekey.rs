//! The actor's part in re-keying one vault, and in taking up a re-key
//! ([`crate::rekey`]): which vault the account moved, and why its secrets
//! don't open. The take-up itself is [`super::take_up`]'s.

use std::sync::Arc;

use keys_account::DeviceCode;
use keys_account::fleet::{
    self, FleetRead, FleetVault, KeyfileKeyRefused, MovedFrom, VaultRekeyRefused, plan_vault_rekey,
};
use keys_pairing::vault_seal::{KEYFILE_KEY_BYTES, mint_keyfile_key};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use super::indexing::put_all;
use super::{Actor, Input, answer};
use crate::ids::{DocId, VaultId};
use crate::index::KeyfileKey;
use crate::rekey::{MoveWord, OfferedMove, RekeyRefused, RekeyVault, RekeyVaultError};
use crate::service::VerbError;
use crate::succession::RemovalSet;
use crate::transport::{Transport, TransportBinder};

pub(super) type RekeyReply = oneshot::Sender<Result<(), RekeyVaultError>>;

/// The document made for a vault being re-keyed, with its write ticket, and
/// what the vault moves from: the document it syncs on and its keyfile key.
pub(crate) struct RekeyDoc<T> {
    /// The node that made it.
    transport: Arc<T>,
    doc: DocId,
    ticket: Zeroizing<String>,
    from_doc: DocId,
    from_key: KeyfileKey,
}

impl<B: TransportBinder> Actor<B> {
    /// Re-keys a vault on its own; see
    /// [`crate::SyncService::rekey_vault`]. First the vault's keyfile key,
    /// from the key provider, and a new document and its ticket, from the
    /// node.
    pub(super) fn rekey_vault(&mut self, request: RekeyVault, reply: RekeyReply) {
        let (transport, from_doc) = match self.kept_vault_asked(&request.vault) {
            Ok(asked) => asked,
            Err(e) => {
                let _ = reply.send(Err(e.into()));
                return;
            }
        };
        let me = self.me.clone();
        let keys = self.keyfile_keys();
        let timeout = self.config.tunables.transport_call_timeout;
        tokio::spawn(async move {
            let made = async {
                // Indexed, so its keyfile is the one sealed for it: one that
                // opens without one has changed.
                let from_key = keys
                    .of(&request.vault)
                    .await?
                    .ok_or(VaultRekeyRefused::KeyfileDiffers)?;
                let doc = answer(timeout, transport.create_doc()).await?;
                match answer(timeout, transport.share_ticket(doc)).await {
                    Ok(ticket) => Ok(RekeyDoc {
                        transport: Arc::clone(&transport),
                        doc,
                        ticket: Zeroizing::new(ticket),
                        from_doc,
                        from_key,
                    }),
                    Err(e) => {
                        let _ = answer(timeout, transport.drop_doc(doc)).await;
                        Err(RekeyVaultError::from(e))
                    }
                }
            }
            .await;
            match made {
                Ok(made) => Self::send(
                    &me,
                    Input::RekeyVaultDoc {
                        request: Box::new(request),
                        made: Box::new(made),
                        reply,
                    },
                ),
                Err(e) => {
                    let _ = reply.send(Err(e));
                }
            }
        });
    }

    /// Plans the re-key into the document `made` for it, and writes it. A
    /// refused plan leaves nothing behind: the document goes.
    pub(super) fn rekey_vault_into(
        &mut self,
        request: &RekeyVault,
        made: RekeyDoc<B::Transport>,
        reply: RekeyReply,
    ) {
        let planned = (|| {
            let (transport, now_on) = self.kept_vault_asked(&request.vault)?;
            // The vault moved meanwhile.
            if now_on != made.from_doc {
                return Err(VerbError::Superseded.into());
            }
            let read = self.read_to_move_from(RemovalSet::Nobody)?;
            let me = self
                .enrolment_in(&read)
                .ok_or(VaultRekeyRefused::NotCurrent)?;
            let vault_id = self
                .named_fleet_vault_on(&read, &request.vault, now_on)
                .ok_or(VaultRekeyRefused::NotIndexedHere)?;
            // The random source failing is also what fails a seal.
            let keyfile_key = mint_keyfile_key().map_err(|_| VerbError::Unsealable)?;
            let records = plan_vault_rekey(
                &read.view,
                &request.account,
                &me,
                &request.vault_key,
                &fleet::RekeyedVault {
                    vault_id,
                    doc_id: made.doc.0,
                    ticket: made.ticket.as_bytes(),
                    keyfile_key: &keyfile_key,
                    members: request.members.clone(),
                    from: MovedFrom {
                        doc_id: made.from_doc.0,
                        keyfile_key: &made.from_key,
                    },
                },
                |ticket| transport.write_ticket_document(ticket).map(|doc| doc.0),
            )?;
            Ok::<_, RekeyVaultError>((transport, self.seal_all(&records)?))
        })();
        let timeout = self.config.tunables.transport_call_timeout;
        tokio::spawn(async move {
            let written = match planned {
                // A write that fails may still have landed, so the document
                // stays: the account may be on it. One it isn't on is listed
                // as an orphan.
                Ok((transport, writes)) => put_all(&transport, writes).await.map_err(Into::into),
                Err(refused) => {
                    let _ = answer(timeout, made.transport.drop_doc(made.doc)).await;
                    Err(refused)
                }
            };
            let _ = reply.send(written);
        });
    }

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
    /// key's commitment is checked, where the secrets are opened. On the
    /// user's `word` the move needs neither a claim nor a proof, but it must
    /// be the one they vouched for, with the code of the device they did.
    pub(super) fn rekey_in<'r>(
        &self,
        read: &'r FleetRead,
        vault: &VaultId,
        word: MoveWord,
        held_key: Option<&[u8; KEYFILE_KEY_BYTES]>,
    ) -> Result<&'r FleetVault, RekeyRefused> {
        let doc = self.synced_doc(vault).ok_or(RekeyRefused::NotMovedOn)?;
        let moved = self
            .indexed_elsewhere(read, vault, doc)
            .ok_or(RekeyRefused::NotMovedOn)?;
        let proven = match (word, held_key) {
            (MoveWord::User(vouch), _) => {
                if vouch.moved != OfferedMove::of(moved) {
                    return Err(RekeyRefused::OfferChanged);
                }
                if vouch.code != DeviceCode::of(&vouch.device) {
                    return Err(RekeyRefused::CodeDiffers);
                }
                true
            }
            (MoveWord::Proof, Some(key)) => {
                moved.move_proven_from(&doc.0, key)
                    || (moved.claims_moved_from(&doc.0) && moved.commits_to(key))
            }
            (MoveWord::Proof, None) => moved.claims_moved_from(&doc.0),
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
