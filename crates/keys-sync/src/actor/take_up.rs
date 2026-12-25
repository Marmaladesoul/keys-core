//! The actor's part in taking up secrets sealed to this device: a re-key
//! of a vault it syncs ([`crate::rekey`]) or a vault switched on for it
//! ([`crate::switch`]). Both open the keyfile's key sealed to this device
//! for the client, and, once the key provider gives that key, join the
//! epoch's document with the ticket sealed beside it in the same record.
//! They differ only in which vault the account has for them to take up,
//! how a refusal reads, and what the joined document's record starts as.

use std::sync::Arc;

use keys_account::fleet::{
    DeviceId as FleetDeviceId, FleetRead, FleetVault, KeyfileKeyRefused, OpenedSecrets,
};
use keys_pairing::DeviceVaultKey;
use keys_pairing::vault_seal::KEYFILE_KEY_BYTES;

use super::rekey::rekey_refused;
use super::switch::take_up_refused;
use super::{Actor, Input, JoinedFor, Reply, Request};
use crate::ids::{DocId, VaultId};
use crate::index::KeyfileKey;
use crate::rekey::{MoveWord, OfferedMove, RekeyOffer, RekeyRefused, RekeyedVault};
use crate::service::VerbError;
use crate::state_file::Proof;
use crate::succession::RemovalSet;
use crate::switch::{SwitchedOnVault, TakeUpRefused};
use crate::transport::{Transport, TransportBinder};

/// What this device takes up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TakeUp {
    /// A re-key of a vault it syncs: the account moved it to a new document,
    /// on this word.
    Rekey(MoveWord),
    /// A vault switched on for it.
    SwitchOn,
}

impl TakeUp {
    /// Why the secrets sealed to this device can't be had, from why they
    /// didn't open.
    fn refused(self) -> fn(KeyfileKeyRefused) -> VerbError {
        match self {
            Self::Rekey(_) => rekey_refused,
            Self::SwitchOn => take_up_refused,
        }
    }

    /// Nothing sealed to this device opens as a ticket for the epoch's
    /// document.
    fn not_sealed(self) -> VerbError {
        match self {
            Self::Rekey(_) => RekeyRefused::NotSealedHere.into(),
            Self::SwitchOn => TakeUpRefused::NotSealedHere.into(),
        }
    }

    /// The key provider doesn't give the sealed keyfile's key yet.
    fn keyfile_not_taken(self) -> VerbError {
        match self {
            Self::Rekey(_) => RekeyRefused::KeyfileNotRekeyed.into(),
            Self::SwitchOn => TakeUpRefused::KeyfileNotTaken.into(),
        }
    }

    /// What the joined document's record starts as.
    fn joined_for(self) -> JoinedFor {
        match self {
            Self::Rekey(MoveWord::Proof) => JoinedFor::Sync,
            Self::Rekey(MoveWord::User(_)) | Self::SwitchOn => JoinedFor::Unshown,
        }
    }
}

/// A take-up: what it takes up, the vault as the client's list names it,
/// and this device's vault key (the app is unlocked).
pub(crate) struct TakeUpRequest {
    pub(super) take_up: TakeUp,
    pub(super) vault: VaultId,
    pub(super) vault_key: Arc<DeviceVaultKey>,
}

impl From<RekeyedVault> for TakeUpRequest {
    fn from(request: RekeyedVault) -> Self {
        Self {
            take_up: TakeUp::Rekey(request.word),
            vault: request.vault,
            vault_key: request.vault_key,
        }
    }
}

impl From<SwitchedOnVault> for TakeUpRequest {
    fn from(request: SwitchedOnVault) -> Self {
        Self {
            take_up: TakeUp::SwitchOn,
            vault: request.vault,
            vault_key: request.vault_key,
        }
    }
}

impl<B: TransportBinder> Actor<B> {
    /// The keyfile's key sealed to this device for the vault `request`
    /// takes up; see [`crate::SyncService::rekeyed_keyfile`] and
    /// [`crate::SyncService::switched_on_keyfile`]. For a re-key, first the
    /// key provider's key for the vault: the old epoch's, which the move
    /// must be proven under before the client changes its copy to the new
    /// key, or the new epoch's, where the client changed it already. One
    /// taken on the user's word has no proof to check.
    pub(super) fn sealed_keyfile(&mut self, request: TakeUpRequest, reply: Reply<KeyfileKey>) {
        if request.take_up != TakeUp::Rekey(MoveWord::Proof) {
            return self.open_sealed_keyfile(&request, None, reply);
        }
        if let Err(e) = self.node_ready() {
            let _ = reply.send(Err(e));
            return;
        }
        let me = self.me.clone();
        let keys = self.keyfile_keys();
        tokio::spawn(async move {
            match keys.of(&request.vault).await {
                Ok(Some(held_key)) => Self::send(
                    &me,
                    Input::SealedKeyfileFrom {
                        request: Box::new(request),
                        held_key,
                        reply,
                    },
                ),
                // A vault that opens without a keyfile isn't synced: there
                // is no old key to prove the move with.
                Ok(None) => {
                    let _ = reply.send(Err(RekeyRefused::MoveUnproven.into()));
                }
                Err(e) => {
                    let _ = reply.send(Err(e));
                }
            }
        });
    }

    /// The keyfile's key sealed to this device for the vault `request`
    /// takes up, a re-key proven under (or already taken up with) `held_key`
    /// where there is one.
    pub(super) fn open_sealed_keyfile(
        &mut self,
        request: &TakeUpRequest,
        held_key: Option<&KeyfileKey>,
        reply: Reply<KeyfileKey>,
    ) {
        let opened = self
            .node_ready()
            .and_then(|()| self.read_to_take_up())
            .and_then(|read| {
                Ok(self
                    .secrets_to_take_up(&read, request, held_key.map(|key| &**key))?
                    .keyfile_key)
            });
        match opened {
            Ok(key) if matches!(request.take_up, TakeUp::Rekey(MoveWord::User(_))) => {
                self.hand_over_vouched(&request.vault, key, reply);
            }
            opened => {
                let _ = reply.send(opened);
            }
        }
    }

    /// Gives `reply` the key of a re-key of `vault` the user vouched for,
    /// once it is on disk that the vault waits for a peer's copy wherever it
    /// goes next. With the key the client changes its copy, and then nothing
    /// tells the move from one that was proven, so a take-up cut short and
    /// begun again without the user's word must find the wait already there.
    ///
    /// Refused while a document is still being joined or created for the
    /// vault: it would move there afterwards, and that document is one this
    /// re-key leaves too, and one just created would land as proved, which
    /// ends the wait.
    fn hand_over_vouched(&mut self, vault: &VaultId, key: KeyfileKey, reply: Reply<KeyfileKey>) {
        if self.pairings.contains_key(vault) {
            let _ = reply.send(Err(VerbError::PairingInFlight));
            return;
        }
        let Some(record) = self.record_mut(vault) else {
            let _ = reply.send(Err(VerbError::TooManyVaults));
            return;
        };
        let left = record.doc;
        if record.proof != Proof::AwaitingCopy {
            record.proof = Proof::AwaitingCopy;
            self.state_changed();
        }
        // Nor may a copy from the document it leaves end that wait.
        let slot = self.slot(vault);
        slot.handed_over_on.extend(left);
        let durable = self.made_durable();
        tokio::spawn(async move {
            let answer = if durable.await {
                Ok(key)
            } else {
                Err(VerbError::StateUnwritable)
            };
            let _ = reply.send(answer);
        });
    }

    /// Takes up what `request` asks; see [`crate::SyncService::take_up_rekey`]
    /// and [`crate::SyncService::take_up_switch_on`]. First the vault's
    /// keyfile key, from the key provider.
    pub(super) fn take_up(&mut self, request: TakeUpRequest, reply: Reply<DocId>) {
        let asked = (|| {
            self.node_ready()?;
            let read = self.read_to_take_up()?;
            self.secrets_to_take_up(&read, &request, None)?;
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
                    Input::TakeUpKeyfile {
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

    /// Joins the epoch's document for `request` if the key provider's
    /// `keyfile_key` for the vault is the one sealed to this device there.
    pub(super) fn take_up_keyfile(
        &mut self,
        request: &TakeUpRequest,
        keyfile_key: Option<&KeyfileKey>,
        reply: Reply<DocId>,
    ) {
        let take_up = request.take_up;
        let sealed = (|| {
            let read = self.read_to_take_up()?;
            let sealed = self.secrets_to_take_up(&read, request, None)?;
            if keyfile_key.is_none_or(|key| **key != *sealed.keyfile_key) {
                return Err(take_up.keyfile_not_taken());
            }
            Ok(sealed)
        })();
        let planned = sealed.and_then(|sealed| {
            // A document ticket is printable ASCII.
            let ticket =
                String::from_utf8(sealed.ticket.to_vec()).map_err(|_| take_up.not_sealed())?;
            let pairing = self
                .begin_pairing(&request.vault)
                .ok_or(VerbError::PairingInFlight)?;
            Ok((ticket, pairing))
        });
        match planned {
            Ok((ticket, pairing)) => self.request(Request::Join {
                vault: request.vault.clone(),
                ticket,
                joined_for: take_up.joined_for(),
                pairing,
                reply,
            }),
            Err(e) => {
                let _ = reply.send(Err(e));
            }
        }
    }

    /// The secrets sealed to this device in `read` for the vault `request`
    /// takes up, opened together from one record whose ticket gives write
    /// access to the epoch's document and whose keyfile key the account
    /// committed to for the epoch. A re-key's move must be proven under
    /// `held_key` where it is given ([`Self::rekey_in`]).
    fn secrets_to_take_up(
        &self,
        read: &FleetRead,
        request: &TakeUpRequest,
        held_key: Option<&[u8; KEYFILE_KEY_BYTES]>,
    ) -> Result<OpenedSecrets, VerbError> {
        let vault = match request.take_up {
            TakeUp::Rekey(word) => self.rekey_in(read, &request.vault, word, held_key)?,
            TakeUp::SwitchOn => self.switched_on_in(read, &request.vault)?,
        };
        if let TakeUp::Rekey(MoveWord::User(vouch)) = request.take_up {
            // What that device sealed, and no other's; nor this one's own,
            // which is never offered.
            let (_, me) = self.enrolled().ok_or(VerbError::NotEnrolled)?;
            return self
                .secrets_by_sealer(read, vault, &request.vault_key, |mut opened| {
                    Iterator::find(&mut opened, |(sealer, _)| {
                        *sealer == vouch.device && *sealer != me.device_id()
                    })
                })?
                .map(|(_, opened)| opened)
                .ok_or(RekeyRefused::OfferChanged.into());
        }
        self.secrets_by_sealer(read, vault, &request.vault_key, |opened| opened.next())?
            .map(|(_, opened)| opened)
            .ok_or_else(|| request.take_up.refused()(KeyfileKeyRefused::NothingOpens))
    }

    /// What the user can be asked to vouch for; see
    /// [`crate::SyncService::rekey_offer`].
    pub(super) fn rekey_offer(
        &mut self,
        vault: &VaultId,
        vault_key: &DeviceVaultKey,
    ) -> Result<RekeyOffer, VerbError> {
        self.node_ready()?;
        let read = self.read_to_take_up()?;
        let doc = self.synced_doc(vault).ok_or(RekeyRefused::NotMovedOn)?;
        let moved = self
            .indexed_elsewhere(&read, vault, doc)
            .ok_or(RekeyRefused::NotMovedOn)?;
        let (_, me) = self.enrolled().ok_or(VerbError::NotEnrolled)?;
        // This device's own code is on the screen that asks for it.
        let from: Vec<_> = self.secrets_by_sealer(&read, moved, vault_key, |opened| {
            opened
                .map(|(sealer, _)| sealer)
                .filter(|sealer| *sealer != me.device_id())
                .collect()
        })?;
        if from.is_empty() {
            return Err(RekeyRefused::NotSealedHere.into());
        }
        Ok(RekeyOffer {
            moved: OfferedMove::of(moved),
            from,
        })
    }

    /// [`VerbError::NodeUnavailable`] while the node isn't running: the
    /// ticket sealed to this device is read through it.
    pub(super) fn node_ready(&self) -> Result<(), VerbError> {
        self.node_unavailable()
            .map_or(Ok(()), |reason| Err(VerbError::NodeUnavailable(reason)))
    }

    /// The latest complete read, with this device's own writes in it, to
    /// take something up from; refused, as fleet writes are, while the
    /// account may be moving to a new fleet document, since a read of the
    /// old one then may not say what the account keeps the vault at.
    pub(super) fn read_to_take_up(&mut self) -> Result<Arc<FleetRead>, VerbError> {
        if let Some(refused) = self.fleet_write_refused() {
            return Err(refused);
        }
        self.read_to_move_from(RemovalSet::Nobody)
    }

    /// What `pick` takes of the secrets sealed to this device (vault key
    /// `vault_key`) for `vault` at its current epoch in `read`: the epoch's
    /// ticket and the keyfile's key, by the device that sealed them.
    fn secrets_by_sealer<T>(
        &self,
        read: &FleetRead,
        vault: &FleetVault,
        vault_key: &DeviceVaultKey,
        pick: impl FnOnce(&mut dyn Iterator<Item = (FleetDeviceId, OpenedSecrets)>) -> T,
    ) -> Result<T, VerbError> {
        let (transport, device) = self.enrolled().ok_or(VerbError::NotEnrolled)?;
        self.enrolment_in(read).ok_or(VerbError::NotEnrolled)?;
        let mut opened = vault.opened_by_sealer(&read.view.devices, &device, vault_key, |ticket| {
            transport.write_ticket_document(ticket).map(|doc| doc.0)
        });
        Ok(pick(&mut opened))
    }
}
