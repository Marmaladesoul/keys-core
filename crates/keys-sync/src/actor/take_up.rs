//! The actor's part in taking up secrets sealed to this device: a re-key
//! of a vault it syncs ([`crate::rekey`]) or a vault switched on for it
//! ([`crate::switch`]). Both open the factors sealed to this device for the
//! client, the keyfile's key and the vault's password, and, once the key
//! provider gives those, join the epoch's document with the ticket sealed
//! beside them in the same record. They differ only in which vault the
//! account has for them to take up, what this device must show first, how a
//! refusal reads, and what the joined document's record starts as.

use std::sync::Arc;

use keys_account::fleet::{
    DeviceId as FleetDeviceId, FleetRead, FleetVault, KeyfileKeyRefused, OpenedSecrets,
};
use keys_pairing::DeviceVaultKey;
use zeroize::Zeroizing;

use super::rekey::rekey_refused;
use super::switch::take_up_refused;
use super::{Actor, Input, JoinedFor, Reply, Request, doc_ticket};
use crate::ids::{DocId, VaultId};
use crate::index::KeyfileKey;
use crate::keyfile::{HeldFactors, SealedFactors};
use crate::rekey::{MoveWord, OfferedMove, RekeyOffer, RekeyRefused, RekeyedVault};
use crate::service::VerbError;
use crate::state_file::Proof;
use crate::succession::RemovalSet;
use crate::switch::{SwitchedOnVault, TakeUpRefused};
use crate::transport::{Transport, TransportBinder, WriteAccess};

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

    /// The key provider doesn't give the vault's password there yet.
    fn password_not_taken(self) -> VerbError {
        match self {
            Self::Rekey(_) => RekeyRefused::PasswordNotRekeyed.into(),
            Self::SwitchOn => TakeUpRefused::PasswordNotTaken.into(),
        }
    }

    /// Why the password the user must type, `typed` so far, isn't
    /// `password`; `Ok` if it is.
    fn typed(self, typed: Option<&[u8]>, password: &[u8]) -> Result<(), VerbError> {
        match (self, typed) {
            (_, Some(typed)) if typed == password => Ok(()),
            (Self::Rekey(_), Some(_)) => Err(RekeyRefused::PasswordWrong.into()),
            (Self::Rekey(_), None) => Err(RekeyRefused::PasswordNeeded.into()),
            (Self::SwitchOn, Some(_)) => Err(TakeUpRefused::PasswordWrong.into()),
            (Self::SwitchOn, None) => Err(TakeUpRefused::PasswordNeeded.into()),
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
/// this device's vault key (the app is unlocked), the keyfile the client kept
/// aside when it changed its copy, if it has, and the password the user typed.
pub(crate) struct TakeUpRequest {
    pub(super) take_up: TakeUp,
    pub(super) vault: VaultId,
    pub(super) vault_key: Arc<DeviceVaultKey>,
    previous_keyfile: Option<KeyfileKey>,
    typed_password: Option<Zeroizing<Vec<u8>>>,
}

impl TakeUpRequest {
    fn typed_password(&self) -> Option<&[u8]> {
        self.typed_password.as_deref().map(Vec::as_slice)
    }
}

/// What was sealed to this device for a vault it takes up, with the vault's
/// password, if a record of it opens.
struct Sealed {
    secrets: OpenedSecrets,
    password: Option<Zeroizing<Vec<u8>>>,
}

impl From<Sealed> for SealedFactors {
    fn from(sealed: Sealed) -> Self {
        Self {
            keyfile_key: sealed.secrets.factors.keyfile_key,
            password: sealed.password,
        }
    }
}

/// What this device holds a vault with as it takes it up. No `Debug`: it is
/// secret.
pub(crate) struct HeldHere {
    /// What the key provider says the vault opens with, if it opens with a
    /// keyfile.
    factors: Option<HeldFactors>,
    /// For a re-key on a holder's word, the access to the document this
    /// device syncs the vault on.
    synced_on: Option<WriteAccess>,
}

impl HeldHere {
    /// What a re-key's move must be proven from: the document this device
    /// syncs the vault on, and the keyfile it held it with there.
    fn moved_from<'a>(
        &'a self,
        request: &'a TakeUpRequest,
    ) -> Option<(&'a WriteAccess, &'a KeyfileKey)> {
        let kept_aside = request.previous_keyfile.as_ref();
        let keyfile_key = kept_aside.or(self.factors.as_ref().map(|held| &held.keyfile_key))?;
        Some((self.synced_on.as_ref()?, keyfile_key))
    }
}

impl From<RekeyedVault> for TakeUpRequest {
    fn from(request: RekeyedVault) -> Self {
        Self {
            take_up: TakeUp::Rekey(request.word),
            vault: request.vault,
            vault_key: request.vault_key,
            previous_keyfile: request.previous_keyfile,
            typed_password: request.typed_password,
        }
    }
}

impl From<SwitchedOnVault> for TakeUpRequest {
    fn from(request: SwitchedOnVault) -> Self {
        Self {
            take_up: TakeUp::SwitchOn,
            vault: request.vault,
            vault_key: request.vault_key,
            previous_keyfile: None,
            typed_password: request.typed_password,
        }
    }
}

impl<B: TransportBinder> Actor<B> {
    /// The factors sealed to this device for the vault `request` takes up;
    /// see [`crate::SyncService::rekeyed_factors`] and
    /// [`crate::SyncService::switched_on_factors`]. For a re-key, first what
    /// this device holds the vault with: the move must be proven from that,
    /// or, on the user's word, its password compared.
    pub(super) fn sealed_factors(&mut self, request: TakeUpRequest, reply: Reply<SealedFactors>) {
        if request.take_up == TakeUp::SwitchOn {
            let sealed = self
                .node_ready()
                .and_then(|()| self.read_to_switch_on_from())
                .and_then(|read| self.switched_on_sealed(&read, &request));
            let _ = reply.send(sealed);
            return;
        }
        self.held_here(request, reply, |request, held, reply| {
            Input::SealedFactorsFrom {
                request,
                held,
                reply,
            }
        });
    }

    /// The factors of a vault switched on for this device. Had it the vault
    /// before, the user must have typed its password: the vault may be one
    /// they shut, which removing it and adding it back mustn't open.
    fn switched_on_sealed(
        &self,
        read: &FleetRead,
        request: &TakeUpRequest,
    ) -> Result<SealedFactors, VerbError> {
        let (vault, sealed) = self.sealed_to_take_up(read, request, None)?;
        let (_, me) = self.enrolled().ok_or_else(|| self.not_enrolled())?;
        if vault.had_by(&me.device_id())
            && let Some(password) = &sealed.password
        {
            request.take_up.typed(request.typed_password(), password)?;
        }
        Ok(sealed.into())
    }

    /// The factors sealed to this device for the re-key `request` takes up,
    /// for a device that holds the vault as `held`.
    pub(super) fn sealed_factors_from(
        &mut self,
        request: &TakeUpRequest,
        held: &HeldHere,
        reply: Reply<SealedFactors>,
    ) {
        let opened = self.read_to_take_up().and_then(|read| {
            // A vault that opens without a keyfile isn't synced: there is
            // nothing to prove the move with.
            let factors = held.factors.as_ref().ok_or(RekeyRefused::MoveUnproven)?;
            let (_, sealed) = self.sealed_to_take_up(&read, request, Some(held))?;
            if matches!(request.take_up, TakeUp::Rekey(MoveWord::User(_)))
                && let Some(password) = &sealed.password
                && **password != *factors.password
            {
                request.take_up.typed(request.typed_password(), password)?;
            }
            Ok(sealed.into())
        });
        match opened {
            Ok(sealed) if matches!(request.take_up, TakeUp::Rekey(MoveWord::User(_))) => {
                self.hand_over_vouched(&request.vault, sealed, reply);
            }
            opened => {
                let _ = reply.send(opened);
            }
        }
    }

    /// Asks what this device holds the vault `request` takes up with, once
    /// the account has it to take up and what was sealed opens, and goes on
    /// with `then`.
    fn held_here<R: Send + 'static>(
        &mut self,
        request: TakeUpRequest,
        reply: Reply<R>,
        then: impl FnOnce(Box<TakeUpRequest>, Box<HeldHere>, Reply<R>) -> Input<B::Transport>
        + Send
        + 'static,
    ) {
        let asked = (|| {
            self.node_ready()?;
            let read = match request.take_up {
                TakeUp::SwitchOn => self.read_to_switch_on_from()?,
                TakeUp::Rekey(_) => self.read_to_take_up()?,
            };
            self.sealed_to_take_up(&read, &request, None)?;
            let (transport, _) = self.enrolled().ok_or_else(|| self.not_enrolled())?;
            let synced_doc = if request.take_up == TakeUp::Rekey(MoveWord::Proof) {
                self.synced_doc(&request.vault)
            } else {
                None
            };
            Ok((transport, synced_doc))
        })();
        let (transport, synced_doc) = match asked {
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
            let held = async {
                let factors = keys.factors(&request.vault).await?;
                let synced_on = match synced_doc {
                    Some(doc) => Some(doc_ticket(timeout, &*transport, doc).await?.1),
                    None => None,
                };
                Ok(HeldHere { factors, synced_on })
            }
            .await;
            match held {
                Ok(held) => Self::send(&me, then(Box::new(request), Box::new(held), reply)),
                Err(e) => {
                    let _ = reply.send(Err(e));
                }
            }
        });
    }

    /// Gives `reply` the factors of a re-key of `vault` the user vouched for,
    /// once it is on disk that the vault waits for a peer's copy wherever it
    /// goes next: with them the client changes its copy, and whatever this
    /// device does after must find the wait already there.
    ///
    /// Refused while a document is still being joined or created for the
    /// vault: it would move there afterwards, and that document is one this
    /// re-key leaves too, and one just created would land as proved, which
    /// ends the wait.
    fn hand_over_vouched(
        &mut self,
        vault: &VaultId,
        sealed: SealedFactors,
        reply: Reply<SealedFactors>,
    ) {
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
                Ok(sealed)
            } else {
                Err(VerbError::StateUnwritable)
            };
            let _ = reply.send(answer);
        });
    }

    /// Takes up what `request` asks; see [`crate::SyncService::take_up_rekey`]
    /// and [`crate::SyncService::take_up_switch_on`]. First what this device
    /// holds the vault with.
    pub(super) fn take_up(&mut self, request: TakeUpRequest, reply: Reply<DocId>) {
        self.held_here(request, reply, |request, held, reply| Input::TakeUpFrom {
            request,
            held,
            reply,
        });
    }

    /// Joins the epoch's document for `request` if this device holds the
    /// vault (`held`) with the factors sealed to it there.
    pub(super) fn take_up_from(
        &mut self,
        request: &TakeUpRequest,
        held: &HeldHere,
        reply: Reply<DocId>,
    ) {
        let take_up = request.take_up;
        let planned = (|| {
            let read = self.read_to_take_up()?;
            let (_, sealed) = self.sealed_to_take_up(&read, request, Some(held))?;
            let factors = held
                .factors
                .as_ref()
                .filter(|held| *held.keyfile_key == *sealed.secrets.factors.keyfile_key)
                .ok_or_else(|| take_up.keyfile_not_taken())?;
            if let Some(password) = &sealed.password
                && **password != *factors.password
            {
                return Err(take_up.password_not_taken());
            }
            // A document ticket is printable ASCII.
            let ticket = String::from_utf8(sealed.secrets.ticket.to_vec())
                .map_err(|_| take_up.not_sealed())?;
            let pairing = self
                .begin_pairing(&request.vault)
                .ok_or(VerbError::PairingInFlight)?;
            Ok((ticket, pairing))
        })();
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

    /// The vault `request` takes up in `read`, and what was sealed to this
    /// device for it: secrets opened together from one record whose ticket
    /// gives write access to the epoch's document and whose factors a holder
    /// of the vault made the epoch with, and the password they open. A
    /// re-key's move must be proven from what this device holds where that is
    /// given ([`Self::rekey_in`]).
    fn sealed_to_take_up<'r>(
        &self,
        read: &'r FleetRead,
        request: &TakeUpRequest,
        held: Option<&HeldHere>,
    ) -> Result<(&'r FleetVault, Sealed), VerbError> {
        let vault = match request.take_up {
            TakeUp::Rekey(word) => {
                let from = match (word, held) {
                    (MoveWord::Proof, Some(held)) => {
                        let (access, key) =
                            held.moved_from(request).ok_or(RekeyRefused::MoveUnproven)?;
                        Some((access, &**key))
                    }
                    _ => None,
                };
                self.rekey_in(read, &request.vault, word, from)?
            }
            TakeUp::SwitchOn => self.switched_on_in(read, &request.vault)?,
        };
        let secrets = self.secrets_to_take_up(read, vault, request)?;
        let password = vault
            .open_password(&secrets.factors.password_key)
            .map(|opened| opened.password);
        Ok((vault, Sealed { secrets, password }))
    }

    /// The secrets sealed to this device for `vault`, for what `request`
    /// takes up.
    fn secrets_to_take_up(
        &self,
        read: &FleetRead,
        vault: &FleetVault,
        request: &TakeUpRequest,
    ) -> Result<OpenedSecrets, VerbError> {
        if let TakeUp::Rekey(MoveWord::User(vouch)) = request.take_up {
            // What that device sealed, and no other's; nor this one's own,
            // which is never offered.
            let (_, me) = self.enrolled().ok_or_else(|| self.not_enrolled())?;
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
        let (_, me) = self.enrolled().ok_or_else(|| self.not_enrolled())?;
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

    /// [`Self::read_to_take_up`] for a switch-on: a read made after a round
    /// of the account's document finished with a peer, since the node
    /// started or the network changed. One before that can be from before
    /// this device was last off or asleep, and name a document of the
    /// vault's the others have left since, which no one would serve. A
    /// device that has left it says so in the account's document, so a round
    /// with it brings that here; one with a peer that is itself behind may
    /// not, and the join then fails, keeping nothing. This waits for nothing
    /// a switch-on doesn't need anyway: it joins a document another device
    /// made, which takes a peer. (A re-key can be this device's own, taken up with no other on.)
    fn read_to_switch_on_from(&mut self) -> Result<Arc<FleetRead>, VerbError> {
        let read = self.read_to_take_up()?;
        let account = self.account.as_ref().ok_or(VerbError::NoAccount)?;
        self.rounds_finished
            .get(&account.config.doc)
            .filter(|before| account.read_generation > **before)
            .map(|_| read)
            .ok_or(VerbError::FleetUnread)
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
    /// ticket and factors, by the device that sealed them.
    fn secrets_by_sealer<T>(
        &self,
        read: &FleetRead,
        vault: &FleetVault,
        vault_key: &DeviceVaultKey,
        pick: impl FnOnce(&mut dyn Iterator<Item = (FleetDeviceId, OpenedSecrets)>) -> T,
    ) -> Result<T, VerbError> {
        let (transport, device) = self.enrolled().ok_or_else(|| self.not_enrolled())?;
        self.enrolment_in(read).ok_or_else(|| self.not_enrolled())?;
        let mut opened = vault.opened_by_sealer(&read.view.devices, &device, vault_key, |ticket| {
            transport.write_access(ticket)
        });
        Ok(pick(&mut opened))
    }
}
