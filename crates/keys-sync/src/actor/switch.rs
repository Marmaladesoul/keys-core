//! The actor's part in switching a vault on for another of the account's
//! devices ([`crate::switch`]): sealing the device the vault's secrets, and,
//! on the device it was switched on for, which vaults it has to take up
//! and whether one is there to take ([`super::take_up`] takes it up).

use keys_account::fleet::{
    FleetRead, FleetVault, HeldVault, KeyfileKeyRefused, SwitchOn as Planned, SwitchRefused,
    VaultId as FleetVaultId, plan_switch_on, switched_on,
};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use super::indexing::put_all;
use super::{Actor, Input, Reply, answer};
use crate::ids::{DocId, VaultId};
use crate::index::KeyfileKey;
use crate::service::VerbError;
use crate::succession::RemovalSet;
use crate::switch::{SwitchOn, SwitchOnError, SwitchedOn, TakeUpRefused};
use crate::transport::{Transport, TransportBinder};

pub(super) type SwitchReply = oneshot::Sender<Result<SwitchedOn, SwitchOnError>>;

impl<B: TransportBinder> Actor<B> {
    /// Switches a vault on for another device; see
    /// [`crate::SyncService::switch_on`]. First the vault's keyfile key,
    /// from the key provider, and its document's ticket, from the node.
    pub(super) fn switch_on(&mut self, request: SwitchOn, reply: SwitchReply) {
        let asked = self.switch_asked(&request.vault);
        let (transport, doc) = match asked {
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
            let keyfile_key = match keys.of(&request.vault).await {
                Ok(Some(key)) => key,
                // Indexed, so its keyfile is the one sealed for it: one that
                // opens without one has changed.
                Ok(None) => {
                    let _ = reply.send(Err(SwitchRefused::KeyfileDiffers.into()));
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
                Input::SwitchOnTicket {
                    request: Box::new(request),
                    doc,
                    ticket,
                    keyfile_key,
                    reply,
                },
            );
        });
    }

    /// Plans the switch-on from the vault document's `ticket` and the
    /// vault's `keyfile_key`, and writes it.
    pub(super) fn switch_on_ticket(
        &mut self,
        request: &SwitchOn,
        doc: DocId,
        ticket: &Zeroizing<String>,
        keyfile_key: &KeyfileKey,
        reply: SwitchReply,
    ) {
        let planned = (|| {
            let (transport, now_on) = self.switch_asked(&request.vault)?;
            // The vault moved meanwhile.
            if now_on != doc {
                return Err(VerbError::Superseded.into());
            }
            let read = self.read_to_move_from(RemovalSet::Nobody)?;
            let me = self.enrolment_in(&read).ok_or(SwitchRefused::NotCurrent)?;
            let fleet_vault = self
                .named_fleet_vault_on(&read, &request.vault, doc)
                .ok_or(SwitchRefused::NotIndexedHere)?;
            let planned = plan_switch_on(
                &read.view,
                &me,
                &request.vault_key,
                &HeldVault {
                    vault_id: fleet_vault,
                    ticket: ticket.as_bytes(),
                    keyfile_key,
                },
                &request.member,
                |ticket| transport.write_ticket_document(ticket).map(|doc| doc.0),
            )?;
            let write = match planned {
                Planned::Seal(record) => Some(self.seal_fleet(&record)?),
                Planned::AlreadySealed => None,
            };
            Ok::<_, SwitchOnError>((transport, write))
        })();
        match planned {
            Ok((_, None)) => {
                let _ = reply.send(Ok(SwitchedOn::AlreadySealed));
            }
            Ok((transport, Some(write))) => {
                tokio::spawn(async move {
                    let written = put_all(&transport, vec![write]).await;
                    let _ = reply.send(
                        written
                            .map(|()| SwitchedOn::Sealed)
                            .map_err(SwitchOnError::from),
                    );
                });
            }
            Err(e) => {
                let _ = reply.send(Err(e));
            }
        }
    }

    /// The node and the vault's document, if this device can write the
    /// fleet document now, the list syncs `vault` on a document the core
    /// holds it on and no release of it is waiting to be heard.
    fn switch_asked(
        &mut self,
        vault: &VaultId,
    ) -> Result<(std::sync::Arc<B::Transport>, DocId), SwitchOnError> {
        let (transport, doc) = self.index_asked(vault)?;
        if self
            .wanted_fleet_vault(vault)
            .is_some_and(|fleet_vault| self.release_in_flight(&fleet_vault))
        {
            return Err(VerbError::ReleaseInFlight.into());
        }
        Ok((transport, doc))
    }

    /// The vaults switched on for this device that the list doesn't name;
    /// see [`crate::SyncService::switched_on`].
    pub(super) fn switched_on(&mut self, reply: Reply<Vec<FleetVaultId>>) {
        let listed = (|| {
            self.node_ready()?;
            let read = self.read_to_take_up()?;
            let me = self.enrolment_in(&read).ok_or(VerbError::NotEnrolled)?;
            let named: Vec<FleetVaultId> = self
                .desired
                .iter()
                .flat_map(|desired| desired.values())
                .filter_map(|wanted| wanted.fleet_vault)
                .collect();
            Ok(switched_on(&read.view, &me.device_id())
                .into_iter()
                .filter(|fleet_vault| !named.contains(fleet_vault))
                .collect())
        })();
        let _ = reply.send(listed);
    }

    /// The vault `read` has switched on for this device, by the id the
    /// client's list names `vault` by, while neither the list nor the core
    /// syncs `vault` on a document yet.
    pub(super) fn switched_on_in<'r>(
        &self,
        read: &'r FleetRead,
        vault: &VaultId,
    ) -> Result<&'r FleetVault, VerbError> {
        let named = self
            .wanted_fleet_vault(vault)
            .ok_or(TakeUpRefused::NotNamed)?;
        let listed_doc = self
            .desired
            .as_ref()
            .and_then(|desired| desired.get(vault))
            .and_then(|wanted| wanted.doc);
        let held_doc = self.state.vaults.get(vault).and_then(|r| r.doc);
        if listed_doc.is_some() || held_doc.is_some() {
            return Err(TakeUpRefused::AlreadySynced.into());
        }
        let me = self.enrolment_in(read).ok_or(VerbError::NotEnrolled)?;
        if !switched_on(&read.view, &me.device_id()).contains(&named) {
            return Err(TakeUpRefused::NotSwitchedOn.into());
        }
        read.view
            .vaults
            .iter()
            .find(|v| v.vault_id == named)
            .ok_or_else(|| TakeUpRefused::NotSwitchedOn.into())
    }
}

/// Why a switched-on vault's secrets can't be had, from why they didn't
/// open.
pub(super) fn take_up_refused(refused: KeyfileKeyRefused) -> VerbError {
    match refused {
        KeyfileKeyRefused::NothingOpens => TakeUpRefused::NotSealedHere,
        KeyfileKeyRefused::SealersDisagree => TakeUpRefused::SealersDisagree,
    }
    .into()
}
