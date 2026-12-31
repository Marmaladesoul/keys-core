//! The actor's part in re-keying one vault, and in taking up a re-key
//! ([`crate::rekey`]): which vault the account moved, and why its secrets
//! don't open. The take-up itself is [`super::take_up`]'s.

use std::sync::Arc;

use keys_account::DeviceCode;
use keys_account::fleet::{
    self, FleetRead, FleetVault, KeyfileKeyRefused, MovedFrom, VaultRekeyRefused,
    plan_vault_put_back, plan_vault_rekey,
};
use keys_pairing::vault_seal::{KEYFILE_KEY_BYTES, VaultFactors};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use super::indexing::put_all;
use super::{Actor, Input, answer, doc_ticket};
use crate::ids::{DocId, VaultId};
use crate::keyfile::HeldFactors;
use crate::rekey::{
    MoveWord, OfferedMove, RekeyRefused, RekeyVault, RekeyVaultError, RekeyedVaultIs,
};
use crate::service::VerbError;
use crate::succession::RemovalSet;
use crate::transport::{Transport, TransportBinder, WriteAccess};

pub(super) type RekeyReply = oneshot::Sender<Result<(), RekeyVaultError>>;

/// The document made for a vault being re-keyed, with its write ticket, and
/// what the vault moves from: the document it syncs on and what it opens with
/// there.
pub(crate) struct RekeyDoc<T> {
    /// The node that made it.
    transport: Arc<T>,
    doc: DocId,
    ticket: Zeroizing<String>,
    from: WriteAccess,
    from_factors: HeldFactors,
}

impl<B: TransportBinder> Actor<B> {
    /// Re-keys a vault on its own; see
    /// [`crate::SyncService::rekey_vault`]. First what the vault opens with,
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
                // The account has, or had, it indexed, so its keyfile is the
                // one sealed for it: one that opens without one has changed.
                let from_factors = keys
                    .factors(&request.vault)
                    .await?
                    .ok_or(VaultRekeyRefused::KeyfileDiffers)?;
                let (_, from) = doc_ticket(timeout, &*transport, from_doc).await?;
                let doc = answer(timeout, transport.create_doc()).await?;
                match answer(timeout, transport.share_ticket(doc)).await {
                    Ok(ticket) => Ok(RekeyDoc {
                        transport: Arc::clone(&transport),
                        doc,
                        ticket: Zeroizing::new(ticket),
                        from,
                        from_factors,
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
            if now_on.0 != made.from.doc_id {
                return Err(VerbError::Superseded.into());
            }
            let read = self.read_to_move_from(RemovalSet::Nobody)?;
            let me = self
                .enrolment_in(&read)
                .ok_or(VaultRekeyRefused::NotCurrent)?;
            let named = match &request.vault_is {
                RekeyedVaultIs::Indexed => self.named_fleet_vault_on(&read, &request.vault, now_on),
                RekeyedVaultIs::LeftOut => self.wanted_fleet_vault(&request.vault),
            };
            let vault_id = named.ok_or(VaultRekeyRefused::NotIndexedHere)?;
            // The random source failing is also what fails a seal.
            let factors = VaultFactors::mint().map_err(|_| VerbError::Unsealable)?;
            let held_password = &made.from_factors.password;
            let vault = fleet::RekeyedVault {
                vault_id,
                doc_id: made.doc.0,
                ticket: made.ticket.as_bytes(),
                factors: &factors,
                password: request.new_password.as_ref().unwrap_or(held_password),
                members: request.members.clone(),
                from: MovedFrom {
                    access: &made.from,
                    keyfile_key: &made.from_factors.keyfile_key,
                },
            };
            let access = |ticket: &[u8]| transport.write_access(ticket);
            let (view, account) = (&read.view, &request.account);
            let records = match &request.vault_is {
                RekeyedVaultIs::Indexed => {
                    let key = &request.vault_key;
                    plan_vault_rekey(view, account, &me, key, &vault, held_password, access)
                }
                RekeyedVaultIs::LeftOut => plan_vault_put_back(view, account, &me, &vault, access),
            }?;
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
    /// ([`FleetVault::claims_moved_from`]). With `held`, the write access to
    /// that document and the keyfile key this device held the vault with
    /// there, the move must be proven under them
    /// ([`FleetVault::move_proven_from`]): what this device checks before it
    /// is given the new factors, and again before it joins the new document.
    /// Without, the claim alone is checked, for a refusal that needs neither.
    /// On the user's `word` the move needs neither a claim nor a proof, but it
    /// must be the one they vouched for, with the code of the device they
    /// did.
    pub(super) fn rekey_in<'r>(
        &self,
        read: &'r FleetRead,
        vault: &VaultId,
        word: MoveWord,
        held: Option<(&WriteAccess, &[u8; KEYFILE_KEY_BYTES])>,
    ) -> Result<&'r FleetVault, RekeyRefused> {
        let doc = self.synced_doc(vault).ok_or(RekeyRefused::NotMovedOn)?;
        let moved = self
            .indexed_elsewhere(read, vault, doc)
            .ok_or(RekeyRefused::NotMovedOn)?;
        let proven = match (word, held) {
            (MoveWord::User(vouch), _) => {
                if vouch.moved != OfferedMove::of(moved) {
                    return Err(RekeyRefused::OfferChanged);
                }
                if vouch.code != DeviceCode::of(&vouch.device) {
                    return Err(RekeyRefused::CodeDiffers);
                }
                true
            }
            // Of the document this device syncs on now: a proof from one it
            // has left moves it nowhere.
            (MoveWord::Proof, Some((access, key))) => {
                access.doc_id == doc.0 && moved.move_proven_from(access, key)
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
