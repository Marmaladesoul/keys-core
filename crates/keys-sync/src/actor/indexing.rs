//! The actor's part in the account's vault index ([`crate::index`]):
//! indexing a vault this device syncs, and taking its part in the indexed
//! vaults it holds. Each asks the key provider what the vaults open with
//! and the node for their documents' tickets, then plans from the latest
//! read that holds this device's own fleet writes, and writes what it
//! planned in order.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use keys_account::DeviceEnrolment;
use keys_account::fleet::{
    FleetRead, Heads, HeldVault, IndexRefused, VaultId as FleetVaultId, moved_off, plan_index,
    plan_take_part,
};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use super::{Actor, Input, Reply, SealedFleetWrite, answer};
use crate::ids::{DocId, VaultId};
use crate::index::{IndexOutcome, IndexVault, IndexVaultError, IndexedVault, TakePart, TakenPart};
use crate::keyfile::{HeldFactors, KeyfileKeys};
use crate::service::VerbError;
use crate::succession::RemovalSet;
use crate::transport::{Transport, TransportBinder};

pub(super) type IndexReply = oneshot::Sender<Result<IndexOutcome, IndexVaultError>>;

/// The id a vault the list names by none is given to name.
enum ToName {
    /// The account already indexes the vault's document by it.
    Indexed(FleetVaultId),
    /// This device hands it out: the vault isn't indexed yet.
    HandedOut(FleetVaultId),
}

/// A held vault to take part in: the document the list syncs it on, that
/// document's ticket, and what the vault opens with.
pub(crate) struct HeldToTake {
    pub(super) vault: VaultId,
    pub(super) doc: DocId,
    ticket: Zeroizing<String>,
    factors: HeldFactors,
}

impl HeldToTake {
    /// As the account's vault `vault_id`.
    pub(super) fn as_held(&self, vault_id: FleetVaultId) -> HeldVault<'_> {
        held_vault(vault_id, &self.ticket, &self.factors)
    }
}

/// What `vault` opens with now, from the key provider, and the ticket of the
/// document `doc` it syncs on, from the node. `None` for a vault that opens
/// without a keyfile.
pub(super) async fn held_now<T: Transport>(
    keys: &KeyfileKeys,
    transport: &T,
    timeout: Duration,
    vault: VaultId,
    doc: DocId,
) -> Result<Option<HeldToTake>, VerbError> {
    let Some(factors) = keys.factors(&vault).await? else {
        return Ok(None);
    };
    let ticket = Zeroizing::new(answer(timeout, transport.share_ticket(doc)).await?);
    Ok(Some(HeldToTake {
        vault,
        doc,
        ticket,
        factors,
    }))
}

/// The account's vault `vault_id` as this device holds it.
pub(super) fn held_vault<'a>(
    vault_id: FleetVaultId,
    ticket: &'a str,
    factors: &'a HeldFactors,
) -> HeldVault<'a> {
    HeldVault {
        vault_id,
        ticket: ticket.as_bytes(),
        keyfile_key: &factors.keyfile_key,
        password: &factors.password,
    }
}

impl<B: TransportBinder> Actor<B> {
    /// Indexes a vault; see [`crate::SyncService::index_vault`]. First the
    /// vault document's ticket, from the node.
    pub(super) fn index_vault(&mut self, request: IndexVault, reply: IndexReply) {
        let asked = self
            .index_asked(&request.vault)
            .map_err(IndexVaultError::from)
            .and_then(|(transport, doc)| {
                let read = self.read_to_move_from(RemovalSet::Nobody)?;
                // A vault the list names by no id is given one to name
                // first, and nothing is written: only a vault named by its
                // id stops publishing to a document a re-key moves it off.
                // Named, the next ask writes under the id the list names.
                // Here only an unnamed vault is refused with an id to name:
                // one the list names by an indexed id is never handed
                // another, and one named by its handed-out id only by the
                // account's plan, which may rename it.
                let fleet_vault = match self.wanted_fleet_vault(&request.vault) {
                    Some(named) if self.may_index_under(&read, &request.vault, doc, named) => {
                        Ok(named)
                    }
                    Some(_) => return Err(IndexVaultError::NotHandedOut),
                    None => {
                        // A document a re-key moved a vault off is
                        // abandoned, not a new vault to mint an id for.
                        if let Some(moved) = moved_off(&read.view, &doc.0) {
                            return Err(IndexRefused::DocMovedOff(moved).into());
                        }
                        let indexed = indexed_as(&read, doc);
                        // A vault new to the index is refused before an id
                        // is handed out for it, as indexing refuses it again
                        // once named.
                        if indexed.is_none()
                            && let Err(full) = read.view.room_for_vault()
                        {
                            return Err(IndexRefused::Full(full).into());
                        }
                        match indexed {
                            Some(fleet_vault) => Err(ToName::Indexed(fleet_vault)),
                            None => Err(ToName::HandedOut(
                                match self.to_index(&request.vault, doc) {
                                    Some(handed_out) => handed_out,
                                    // The RNG failing is also what fails a seal.
                                    None => keys_pairing::random_id()
                                        .map_err(|_| VerbError::Unsealable)?,
                                },
                            )),
                        }
                    }
                };
                Ok((transport, doc, fleet_vault))
            });
        let (transport, doc, fleet_vault) = match asked {
            Ok((transport, doc, Ok(fleet_vault))) => (transport, doc, fleet_vault),
            Ok((_, _, Err(ToName::Indexed(fleet_vault)))) => {
                let _ = reply.send(Ok(IndexOutcome::ToName(fleet_vault)));
                return;
            }
            Ok((_, doc, Err(ToName::HandedOut(fleet_vault)))) => {
                self.hand_out(&request.vault, doc, fleet_vault, reply);
                return;
            }
            Err(e) => {
                let _ = reply.send(Err(e));
                return;
            }
        };
        let me = self.me.clone();
        let keys = self.keyfile_keys();
        let timeout = self.config.tunables.transport_call_timeout;
        tokio::spawn(async move {
            let factors = match keys.factors(&request.vault).await {
                Ok(Some(factors)) => factors,
                Ok(None) => {
                    let _ = reply.send(Err(VerbError::KeyfileRequired.into()));
                    return;
                }
                Err(e) => {
                    let _ = reply.send(Err(e.into()));
                    return;
                }
            };
            let ticket = match answer(timeout, transport.share_ticket(doc)).await {
                Ok(ticket) => Zeroizing::new(ticket),
                Err(e) => {
                    let _ = reply.send(Err(e.into()));
                    return;
                }
            };
            Self::send(
                &me,
                Input::IndexTicket {
                    request: Box::new(request),
                    doc,
                    fleet_vault,
                    ticket,
                    factors: Box::new(factors),
                    reply,
                },
            );
        });
    }

    /// Gives `fleet_vault` as the id to name `vault` by on `doc`, once the
    /// state file holds it as the id the vault may be indexed under: an id
    /// handed out and lost would leave the vault named by an id the core
    /// counts as having left the account.
    fn hand_out(
        &mut self,
        vault: &VaultId,
        doc: DocId,
        fleet_vault: FleetVaultId,
        reply: IndexReply,
    ) {
        if let Some(record) = self
            .state
            .vaults
            .get_mut(vault)
            .filter(|r| r.doc == Some(doc))
            && record.to_index != Some(fleet_vault)
        {
            record.to_index = Some(fleet_vault);
            self.state_changed();
        }
        let durable = self.made_durable();
        tokio::spawn(async move {
            let _ = reply.send(if durable.await {
                Ok(IndexOutcome::ToName(fleet_vault))
            } else {
                Err(VerbError::StateUnwritable.into())
            });
        });
    }

    /// The id this device handed out for `vault` to be named by on `doc`,
    /// not yet indexed as far as its reads have shown.
    pub(super) fn to_index(&self, vault: &VaultId, doc: DocId) -> Option<FleetVaultId> {
        self.state
            .vaults
            .get(vault)
            .filter(|record| record.doc == Some(doc))
            .and_then(|record| record.to_index)
    }

    /// Whether `vault`, synced on `doc` and named by `named`, may be indexed
    /// under that id: the account indexes it (asking again finishes what
    /// was written, or the plan refuses it), or this device handed it out
    /// for the vault on that document. Any other id names a vault that left
    /// the account (a move wrote it off), or isn't the account's: writing a
    /// first epoch under it would send every device still syncing the vault
    /// back to publishing on a document a removed device may read. That
    /// holds even where the account indexes `doc` as another vault (the
    /// old identity key can sign one there): the plan's refusal would name
    /// that vault's id, and a client renaming to it would publish there.
    fn may_index_under(
        &self,
        read: &FleetRead,
        vault: &VaultId,
        doc: DocId,
        named: FleetVaultId,
    ) -> bool {
        read.view.vaults.iter().any(|v| v.vault_id == named)
            || self.to_index(vault, doc) == Some(named)
    }

    /// Plans the index from the vault document's `ticket` and the vault's
    /// `factors`, and writes it.
    pub(super) fn index_ticket(
        &mut self,
        request: &IndexVault,
        doc: DocId,
        fleet_vault: FleetVaultId,
        ticket: &Zeroizing<String>,
        factors: &HeldFactors,
        reply: IndexReply,
    ) {
        let planned = (|| {
            let (transport, now_on) = self.index_asked(&request.vault)?;
            // The vault moved, or the list now names it by another id, or
            // by none.
            if now_on != doc || self.wanted_fleet_vault(&request.vault) != Some(fleet_vault) {
                return Err(VerbError::Superseded.into());
            }
            if self.release_in_flight(&fleet_vault) {
                return Err(VerbError::ReleaseInFlight.into());
            }
            let read = self.read_to_move_from(RemovalSet::Nobody)?;
            if !self.may_index_under(&read, &request.vault, doc, fleet_vault) {
                return Err(IndexVaultError::NotHandedOut);
            }
            let me = self.enrolment_in(&read).ok_or(IndexRefused::NotCurrent)?;
            let records = plan_index(
                &read.view,
                &request.account,
                &me,
                &request.vault_key,
                &held_vault(fleet_vault, ticket, factors),
                &doc.0,
                self.heads(&request.vault),
                |ticket| transport.write_access(ticket),
            )?;
            let writes = self.seal_all(&records)?;
            Ok::<_, IndexVaultError>((transport, writes))
        })();
        match planned {
            Ok((transport, writes)) => {
                // The plan refuses a vault indexed with another.
                self.password_found(&request.vault, true);
                tokio::spawn(async move {
                    let written = put_all(&transport, writes).await;
                    let _ = reply.send(
                        written
                            .map(|()| IndexOutcome::Indexed(fleet_vault))
                            .map_err(Into::into),
                    );
                });
            }
            Err(e) => {
                let _ = reply.send(Err(e));
            }
        }
    }

    /// Takes this device's part in the indexed vaults it holds; see
    /// [`crate::SyncService::take_part`]. First what the vaults open with,
    /// from the key provider, and their documents' tickets, from the node.
    pub(super) fn take_part(&mut self, request: TakePart, reply: Reply<TakenPart>) {
        let asked = (|| {
            let transport = self.fleet_writer()?;
            let read = self.read_to_move_from(RemovalSet::Nobody)?;
            // A vault the list names by no id takes no part yet: only one
            // named by its id stops publishing to a document a re-key moves
            // it off, so it is given its id to name first. So is one named
            // by the id this device handed out, where another device
            // indexed the document first, under its own.
            let mut indexed: Vec<(VaultId, DocId)> = Vec::new();
            let mut to_name = Vec::new();
            for vault in self.desired.iter().flat_map(|desired| desired.keys()) {
                let Some(doc) = self.synced_doc(vault) else {
                    continue;
                };
                let named = self.wanted_fleet_vault(vault);
                let handed_out = named.is_some() && named == self.to_index(vault, doc);
                if named.is_some() && self.named_fleet_vault_on(&read, vault, doc).is_some() {
                    indexed.push((vault.clone(), doc));
                } else if (named.is_none() || handed_out)
                    && let Some(fleet_vault) = indexed_as(&read, doc)
                {
                    to_name.push(IndexedVault {
                        vault: vault.clone(),
                        fleet_vault,
                    });
                }
            }
            Ok((transport, indexed, to_name))
        })();
        let (transport, indexed, to_name) = match asked {
            Ok(asked) => asked,
            Err(e) => {
                let _ = reply.send(Err(e));
                return;
            }
        };
        let me = self.me.clone();
        let keys = self.keyfile_keys();
        let timeout = self.config.tunables.transport_call_timeout;
        tokio::spawn(async move {
            let mut held = Vec::with_capacity(indexed.len());
            // A vault whose key factors or ticket can't be had now waits
            // for the next ask, one whose key factors can't be used or that
            // opens without a keyfile waits for the user; the others go
            // ahead.
            let mut left_out = TakenPart {
                to_name,
                ..TakenPart::default()
            };
            for (vault, doc) in indexed {
                match held_now(&keys, &*transport, timeout, vault.clone(), doc).await {
                    Ok(Some(now)) => held.push(now),
                    // Indexed, so the keyfile sealed for it is gone here.
                    Ok(None) => left_out.keyfile_changed.push(vault),
                    Err(VerbError::KeyFactorsUnusable) => left_out.unusable.push(vault),
                    Err(_) => left_out.later.push(vault),
                }
            }
            Self::send(
                &me,
                Input::TakePartTickets {
                    request: Box::new(request),
                    held,
                    left_out: Box::new(left_out),
                    reply,
                },
            );
        });
    }

    /// Plans this device's part in the `held` vaults and writes it,
    /// answering with the vaults it took part in beside those `left_out`
    /// lists already.
    pub(super) fn take_part_tickets(
        &mut self,
        request: &TakePart,
        held_vaults: &[HeldToTake],
        mut left_out: TakenPart,
        reply: Reply<TakenPart>,
    ) {
        let planned = (|| {
            let transport = self.fleet_writer()?;
            let read = self.read_to_move_from(RemovalSet::Nobody)?;
            let me = self
                .enrolment_in(&read)
                .ok_or_else(|| self.not_enrolled())?;
            // Each held vault still synced on the document its ticket is
            // for, and indexed there as the list names it.
            let mut local: BTreeMap<FleetVaultId, VaultId> = BTreeMap::new();
            let mut held = Vec::new();
            for vault in held_vaults {
                // A vault this device is letting go keeps its released
                // holding.
                let Some(fleet_vault) = self
                    .named_fleet_vault_on(&read, &vault.vault, vault.doc)
                    .filter(|_| self.synced_doc(&vault.vault) == Some(vault.doc))
                    .filter(|fleet_vault| !self.release_in_flight(fleet_vault))
                else {
                    continue;
                };
                local.insert(fleet_vault, vault.vault.clone());
                held.push((vault.as_held(fleet_vault), self.heads(&vault.vault)));
            }
            let taken = plan_take_part(&read.view, &me, &request.vault_key, &held, |ticket| {
                transport.write_access(ticket)
            })
            .map_err(|refused| match refused {
                IndexRefused::NotCurrent => VerbError::NotEnrolled,
                _ => VerbError::Unsealable,
            })?;
            let local_of = |vaults: &[FleetVaultId]| -> Vec<VaultId> {
                vaults
                    .iter()
                    .filter_map(|fleet_vault| local.get(fleet_vault).cloned())
                    .collect()
            };
            left_out
                .keyfile_changed
                .extend(local_of(&taken.keyfile_differs));
            left_out.later.extend(local_of(&taken.ticket_unsealable));
            let password_differs = local_of(&taken.password_differs);
            let not_switched_on = local_of(&taken.without_password_key);
            let indexed: Vec<IndexedVault> = held
                .iter()
                .map(|(vault, _)| vault.vault_id)
                .filter(|fleet_vault| {
                    ![
                        &taken.skipped,
                        &taken.keyfile_differs,
                        &taken.ticket_unsealable,
                        &taken.without_password_key,
                    ]
                    .iter()
                    .any(|left| left.contains(fleet_vault))
                })
                .filter_map(|fleet_vault| {
                    local.get(&fleet_vault).map(|local| IndexedVault {
                        vault: local.clone(),
                        fleet_vault,
                    })
                })
                .collect();
            let writes = self.seal_all(&taken.records)?;
            // Each it wrote a holding for.
            let dropped: Vec<(VaultId, u64)> = indexed
                .iter()
                .map(|taken| &taken.vault)
                .chain(&not_switched_on)
                .filter(|vault| self.file_replaced(vault))
                .map(|vault| (vault.clone(), self.forgets(vault)))
                .collect();
            Ok::<_, VerbError>((
                transport,
                writes,
                dropped,
                TakenPart {
                    indexed,
                    password_differs,
                    not_switched_on,
                    ..left_out
                },
            ))
        })();
        match planned {
            Ok((transport, writes, dropped, taken)) => {
                // A vault whose keyfile changed was never compared.
                let compared = (taken.indexed.iter().map(|indexed| &indexed.vault))
                    .chain(&taken.not_switched_on);
                for vault in compared {
                    self.password_found(vault, !taken.password_differs.contains(vault));
                }
                let me = self.me.clone();
                tokio::spawn(async move {
                    let written = put_all(&transport, writes).await;
                    if written.is_ok() && !dropped.is_empty() {
                        Self::send(&me, Input::ClaimsDropped(dropped));
                    }
                    let _ = reply.send(written.map(|()| taken));
                });
            }
            Err(e) => {
                let _ = reply.send(Err(e));
            }
        }
    }

    /// The node and the vault's document, if this device can write the
    /// fleet document now and the client's list syncs `vault` on a
    /// document the core holds it on.
    pub(super) fn index_asked(
        &self,
        vault: &VaultId,
    ) -> Result<(Arc<B::Transport>, DocId), VerbError> {
        let transport = self.fleet_writer()?;
        let doc = self.synced_doc(vault).ok_or(VerbError::NoDoc)?;
        Ok((transport, doc))
    }

    /// What asks the key provider what vaults open with, off the actor.
    pub(super) fn keyfile_keys(&self) -> KeyfileKeys {
        KeyfileKeys {
            keys: Arc::clone(&self.host.keys),
            gate: self.gate.clone(),
            timeout: self.config.tunables.foreign_call_timeout,
        }
    }

    /// The node, if this device can write to the fleet document now.
    pub(super) fn fleet_writer(&self) -> Result<Arc<B::Transport>, VerbError> {
        if let Some(reason) = self.node_unavailable() {
            return Err(VerbError::NodeUnavailable(reason));
        }
        if let Some(refused) = self.fleet_write_refused() {
            return Err(refused);
        }
        self.account.as_ref().ok_or(VerbError::NoAccount)?;
        let (transport, _) = self.enrolled().ok_or_else(|| self.not_enrolled())?;
        Ok(transport)
    }

    /// The document the client's list syncs `vault` on, if the core holds
    /// it there.
    pub(super) fn synced_doc(&self, vault: &VaultId) -> Option<DocId> {
        self.wanted_doc(vault)
            .filter(|doc| self.state.vaults.get(vault).and_then(|r| r.doc) == Some(*doc))
    }

    /// The documents this device syncs the account's vault `fleet_vault`
    /// on: each under a vault its client's list names by that id, synced
    /// there as its state confirms. Only a vault named by its id stops
    /// publishing to a document it moved off and can take a re-key up, so
    /// one named by none doesn't count.
    pub(super) fn docs_syncing_fleet_vault(&self, fleet_vault: FleetVaultId) -> Vec<DocId> {
        let mut docs: Vec<DocId> = self
            .state
            .vaults
            .keys()
            .filter(|vault| self.wanted_fleet_vault(vault) == Some(fleet_vault))
            .filter_map(|vault| self.synced_doc(vault))
            .collect();
        docs.sort_unstable();
        docs.dedup();
        docs
    }

    /// A vault of the client's list named by the account's `fleet_vault`
    /// and synced on `doc`, as its state confirms.
    pub(super) fn vault_syncing(&self, fleet_vault: FleetVaultId, doc: DocId) -> Option<VaultId> {
        self.state
            .vaults
            .keys()
            .find(|vault| {
                self.wanted_fleet_vault(vault) == Some(fleet_vault)
                    && self.synced_doc(vault) == Some(doc)
            })
            .cloned()
    }

    /// The id the client's list names `vault` by, where `read` indexes
    /// that id on `doc`.
    pub(super) fn named_fleet_vault_on(
        &self,
        read: &FleetRead,
        vault: &VaultId,
        doc: DocId,
    ) -> Option<FleetVaultId> {
        self.wanted_fleet_vault(vault).filter(|named| {
            read.view
                .vaults
                .iter()
                .any(|v| v.vault_id == *named && v.doc_id == doc.0)
        })
    }

    /// This device's enrolment, as a current device in `read`.
    pub(super) fn enrolment_in(&self, read: &FleetRead) -> Option<DeviceEnrolment> {
        let (_, device) = self.enrolled()?;
        let me = device.device_id();
        read.view
            .devices
            .iter()
            .find(|d| d.enrolment.device_id() == me)
            .map(|d| d.enrolment.clone())
    }

    /// What this device has of `vault`'s copies, for its holding: its own
    /// copy, and what its vault file holds of each current device's
    /// (nothing claimed while a merge waits for the engine's save).
    pub(super) fn heads(&self, vault: &VaultId) -> Heads {
        let status = self.vault_status(vault);
        let replaced = self.file_replaced(vault);
        let vouched = self.state.vaults.get(vault).and_then(|r| r.vouched);
        let vouched = vouched.map(|file| file.hash);
        // A copy published from the file before says nothing of this one.
        let own = (status.own_copy).filter(|copy| !replaced || Some(*copy) == vouched);
        Heads {
            own: own.map(|copy| copy.0),
            peers: status
                .merged_copies
                .unwrap_or_default()
                .into_iter()
                .map(|(device, copy)| (device.into(), copy.0))
                .collect(),
            claims_void: replaced,
        }
    }

    /// Whether `vault`'s file was replaced, and may lack what this device
    /// said before that it had merged.
    pub(super) fn file_replaced(&self, vault: &VaultId) -> bool {
        let record = self.state.vaults.get(vault);
        record.is_some_and(|record| record.file_replaced)
    }

    /// Seals `records` in order at this device's next sequences.
    pub(super) fn seal_all(
        &mut self,
        records: &[keys_account::fleet::FleetRecord],
    ) -> Result<Vec<SealedFleetWrite>, VerbError> {
        records
            .iter()
            .map(|record| self.seal_fleet(record))
            .collect()
    }
}

/// The id in the account of the vault `read` indexes on `doc`, if any.
fn indexed_as(read: &FleetRead, doc: DocId) -> Option<FleetVaultId> {
    read.view
        .vaults
        .iter()
        .find(|v| v.doc_id == doc.0)
        .map(|v| v.vault_id)
}

/// Writes `writes` in the order they were sealed.
pub(super) async fn put_all<T: Transport>(
    transport: &Arc<T>,
    writes: Vec<SealedFleetWrite>,
) -> Result<(), VerbError> {
    for write in writes {
        write.put(Arc::clone(transport)).await?;
    }
    Ok(())
}
