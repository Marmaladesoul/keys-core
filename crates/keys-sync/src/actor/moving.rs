//! The actor's part in moving the account to a new fleet document
//! ([`crate::succession`]): running a removal, following a move made
//! elsewhere, taking a move up once the client names it, serving the old
//! document to the devices still on it and, for a window, to a device it
//! removed, and forgetting the account.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use keys_account::fleet::{
    FleetRead, RecoveryChangeAsks, RecoveryChangeYes, RemovalRefused, VaultId as FleetVaultId,
};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use super::{AccountSlot, Actor, Input, Node, OwnWrites, Reply, device_authors, doc_ticket};
use crate::foreign::{Called, Trait};
use crate::ids::{AuthorId, DocId, VaultId};
use crate::keyfile::KeyfileKeys;
use crate::service::VerbError;
use crate::state_file::FleetRecord;
use crate::status::WaitReason;
use crate::succession::{
    self, Asked, Ctx, FleetMove, Followed, MayMiss, Moved, NewDocWritten, PlannedFrom, RekeyFrom,
    RemovalSet, RemoveDeviceError, Removing,
};
use crate::transport::{NodeSecret, Transport, TransportBinder, TransportError};

pub(super) type RemovalReply = oneshot::Sender<Result<FleetMove, RemoveDeviceError>>;

/// Where a move to a new fleet document is.
#[derive(Debug, Default)]
pub(super) enum Moving {
    #[default]
    Idle,
    /// A removal runs; a result for any other token is let go. `doc` is
    /// its new document once written.
    Removing { token: u64, doc: Option<DocId> },
    /// A successor this device opened, naming `doc`, is being followed.
    Following { token: u64, doc: DocId },
    /// A removal (or Lost or Stolen) whose new document is written but
    /// whose old document's records didn't all land: asking again for the
    /// same move writes them again.
    Unfinished(Box<NewDocWritten>),
    /// Made, for the client to store and name.
    Ready(Box<Moved>),
}

impl Moving {
    /// The move made, if one waits for the client.
    pub(super) fn ready(&self) -> Option<&FleetMove> {
        match self {
            Self::Ready(moved) => Some(&moved.moved),
            _ => None,
        }
    }

    /// The new document of a move kept for the client, kept to finish, or
    /// being finished.
    pub(super) fn doc(&self) -> Option<DocId> {
        match self {
            Self::Ready(moved) => Some(moved.moved.doc),
            Self::Unfinished(written) => Some(written.moved.moved.doc),
            Self::Removing { doc, .. } => *doc,
            Self::Following { doc, .. } => Some(*doc),
            Self::Idle => None,
        }
    }

    /// The documents only the move names that this device lets go of with
    /// it: its new fleet document and, for a removal left unfinished, its
    /// re-keyed vaults' new documents (a move kept for the client to name
    /// keeps only the fleet document's; the orphan listing finds the rest).
    pub(super) fn docs(&self) -> Vec<DocId> {
        match self {
            Self::Unfinished(written) => written.docs().collect(),
            _ => self.doc().into_iter().collect(),
        }
    }

    fn is(&self, token: u64) -> bool {
        matches!(self, Self::Removing { token: t, .. } | Self::Following { token: t, .. } if *t == token)
    }
}

/// How a document the core no longer wants is let go of.
#[derive(Clone, Copy)]
pub(super) enum LetGo {
    /// Closed, its content kept: others may still need it.
    Leave,
    /// Deleted: nobody else was ever pointed at it.
    Drop,
}

impl<B: TransportBinder> Actor<B> {
    /// What a move's tasks run with: the bound node and this device's keys.
    fn move_ctx(&self) -> Option<Ctx<B::Transport>> {
        let (transport, device) = self.enrolled()?;
        Some(Ctx {
            transport,
            device,
            clock: Arc::clone(&self.config.clock),
            tunables: self.config.tunables.clone(),
        })
    }

    /// The fleet epoch this device accepted for the named account's
    /// document.
    pub(super) fn accepted_epoch(&self) -> Option<u64> {
        let account = self.account.as_ref()?;
        self.state
            .fleet
            .as_ref()
            .filter(|fleet| fleet.doc == account.config.doc)
            .and_then(|fleet| fleet.accepted_epoch)
    }

    /// [`Self::read_to_move_from`] for a move asked anew: what an earlier
    /// one waited for counts no more.
    fn read_for_move(&mut self, removing: RemovalSet<'_>) -> Result<Arc<FleetRead>, VerbError> {
        if let Some(account) = self.account.as_mut() {
            account.waited_for.clear();
        }
        self.read_to_move_from(removing)
    }

    /// The account's latest fleet read, whatever it missed of other devices'
    /// entries, if it lists every fleet write this device sealed; otherwise
    /// [`VerbError::FleetUnread`], with another read asked for.
    pub(super) fn read_with_own_writes(&mut self) -> Result<Arc<FleetRead>, VerbError> {
        let account = self.account.as_mut().ok_or(VerbError::NoAccount)?;
        if account.own_writes != OwnWrites::Read {
            account.dirty = true;
            return Err(VerbError::FleetUnread);
        }
        (account.read.as_ref())
            .map(|(read, _)| Arc::clone(read))
            .ok_or(VerbError::FleetUnread)
    }

    /// The account's latest fleet read, to run, finish or follow a move
    /// removing the devices `removing` names from; the only way a move gets
    /// one. It must have listed and fetched every entry but those
    /// [`RemovalSet::may_miss`] lets go of, since what a read missing
    /// others says of the roster may be what they changed (a tombstone not
    /// yet fetched would leave a removed device's successor counting), and
    /// list every fleet write this device sealed, since its word carried
    /// over is what the read says. Otherwise [`VerbError::FleetUnread`],
    /// with another read asked for if a write may be what it misses, and
    /// the writers the move waits for read first from then on.
    pub(super) fn read_to_move_from(
        &mut self,
        removing: RemovalSet<'_>,
    ) -> Result<Arc<FleetRead>, VerbError> {
        let read = self.read_with_own_writes()?;
        let account = self.account.as_mut().ok_or(VerbError::NoAccount)?;
        let may_miss = removing.may_miss(&read);
        let misses_nothing = matches!(may_miss, MayMiss::Nothing);
        let (enough, waited_for) = match may_miss {
            // Every device: past the read's byte cap, the largest of them
            // would otherwise be left out of every read.
            MayMiss::Nothing => (account.missed_nothing(), Some(device_authors(&read))),
            MayMiss::Only(writers) => {
                let others = device_authors(&read)
                    .into_iter()
                    .filter(|author| !writers.contains(author))
                    .collect();
                let enough =
                    account.missed.only_by(&writers) && account.overflowed.only_by(&writers);
                (enough, Some(others))
            }
            MayMiss::AllBut(writers) => {
                let enough = account.missed.spares(&writers) && account.overflowed.spares(&writers);
                (enough, Some(writers))
            }
            MayMiss::Anything => (true, None),
        };
        if enough && misses_nothing {
            // Nothing was missed, so nothing need be read first any more.
            account.waited_for.clear();
        }
        if !enough {
            // A move, or a verb that may miss nothing, waits for these:
            // should a read past its byte cap have
            // left one of them out, the reads from now on take them first,
            // however many others write more or less, so asking again finds
            // them read.
            // A verb that may miss nothing leaves a removal's alone: those
            // are the writers that removal can't go on without.
            if let Some(waited_for) =
                waited_for.filter(|_| !misses_nothing || account.waited_for.is_empty())
            {
                account.waited_for = waited_for;
                account.dirty = true;
            }
            return Err(VerbError::FleetUnread);
        }
        Ok(read)
    }

    /// Whether removing a device is held up only by a flood from writers
    /// the account doesn't count among its devices: everything the latest
    /// read missed or left unlisted is theirs, or the removed device's, and
    /// they wrote past their cap or their allowance. A device that joined
    /// moments ago, whose enrolment isn't read yet, is no such flood: it
    /// writes far less, and waiting for it is right.
    fn held_by_unknown_flood(&self, removing: RemovalSet<'_>) -> bool {
        let Some(account) = self.account.as_ref() else {
            return false;
        };
        let Some((read, _)) = account.read.as_ref() else {
            return false;
        };
        let MayMiss::Only(removed) = removing.may_miss(read) else {
            return false;
        };
        let devices: BTreeSet<AuthorId> = device_authors(read)
            .into_iter()
            .filter(|author| !removed.contains(author))
            .collect();
        let flooded = account.overflowed.others_past_cap()
            || account
                .over_allowance
                .iter()
                .any(|a| !devices.contains(a) && !removed.contains(a));
        account.own_writes == OwnWrites::Read
            && flooded
            && account.missed.spares(&devices)
            && account.overflowed.spares(&devices)
    }

    /// Whether the account keys a move was given aren't the account as
    /// named: a device that followed a replacement but hasn't stored the
    /// new keys yet still holds the old ones, and an enrolment they signed,
    /// which would plan a move nobody else follows.
    fn not_the_named_account(&self, request: &Asked) -> bool {
        self.account.as_ref().is_some_and(|account| {
            let keys = request.account();
            keys.identity_public_key() != account.config.identity
                || keys.recovery_public_key() != account.config.recovery
        })
    }

    /// Where this device holds each vault `request` re-keys: the document it syncs the vault on, which its move
    /// proof is made from, and the client's vault there, whose keyfile key
    /// proves the move. The one `old` indexes the vault at, where this
    /// device syncs it there; otherwise the one `old` shows this device
    /// holding it on, where it syncs it there; otherwise the only other it
    /// syncs it on (a device the account tombstoned holds nothing in the
    /// read, but runs Lost or Stolen from where it syncs). The plan takes
    /// one other than the indexed document only where no remaining device
    /// may hold the vault at its epoch (one that hasn't taken it up yet
    /// would be stranded: it takes that up first). Its list must name the
    /// vault by its id: only then does it stop publishing to the document
    /// the vault moves off, and take its own re-key up. A vault it syncs
    /// nowhere is one it doesn't hold, and so is one it syncs on several
    /// documents, none the read indexes it at or shows it holding it on: it
    /// can't tell which it holds ([`RemovalRefused::NotHeldByRemover`]).
    /// A removal is refused for one it doesn't hold; Lost or Stolen, which
    /// nothing the read says may stop, leaves that vault out.
    fn rekey_sources(
        &self,
        old: &FleetRead,
        request: &Asked,
    ) -> Result<Vec<RekeySource>, RemovalRefused> {
        let sources = request
            .rekeyed()
            .iter()
            .map(|rekeyed| self.rekey_source(old, rekeyed.vault_id));
        match request {
            Asked::Remove(_) => sources.collect(),
            Asked::LostOrStolen(_) => Ok(sources.filter_map(Result::ok).collect()),
        }
    }

    /// The first vault a removal would re-key with the password it opens with
    /// here, where that isn't known to be the account's current one: the
    /// other members would all change to it. One this device takes from
    /// another document than the indexed one has no other member there.
    fn rekeyed_under_another_password(
        &self,
        old: &FleetRead,
        request: &Asked,
        sources: &[RekeySource],
    ) -> Option<FleetVaultId> {
        let Asked::Remove(removal) = request else {
            return None;
        };
        let kept =
            |id| (removal.rekeyed.iter()).any(|v| v.vault_id == id && v.new_password.is_none());
        let indexed = |source: &RekeySource| {
            (old.view.vaults.iter())
                .any(|v| v.vault_id == source.vault_id && v.doc_id == source.doc.0)
        };
        sources
            .iter()
            .filter(|source| kept(source.vault_id) && indexed(source))
            .find(|source| !self.password_is_current(&source.vault, source.doc))
            .map(|source| source.vault_id)
    }

    /// [`Self::rekey_sources`] for one vault.
    fn rekey_source(
        &self,
        old: &FleetRead,
        vault_id: FleetVaultId,
    ) -> Result<RekeySource, RemovalRefused> {
        let me = self.enrolled().map(|(_, device)| device.device_id());
        let indexed = old
            .view
            .vaults
            .iter()
            .find(|vault| vault.vault_id == vault_id)
            .ok_or(RemovalRefused::UnknownVault(vault_id))?;
        let synced = self.docs_syncing_fleet_vault(vault_id);
        let held_on = indexed
            .holdings
            .iter()
            .find(|(holder, _)| Some(*holder) == me)
            .map(|(_, holding)| DocId(holding.doc_id));
        let doc = [Some(DocId(indexed.doc_id)), held_on]
            .into_iter()
            .flatten()
            .find(|doc| synced.contains(doc))
            .or(match synced.as_slice() {
                [only] => Some(*only),
                _ => None,
            })
            .ok_or(RemovalRefused::NotHeldByRemover(vault_id))?;
        let vault = self
            .vault_syncing(vault_id, doc)
            .ok_or(RemovalRefused::NotHeldByRemover(vault_id))?;
        Ok(RekeySource {
            vault_id,
            doc,
            vault,
        })
    }

    /// Finishes a move whose new document was `written` (asked again after
    /// it was): the old document's part, against `read`, a read past the
    /// move's gate. If the account moved on without this move
    /// ([`succession::overtaken`]), it is refused, and following that one
    /// lets go of it. A read naming no successor leaves a removal only as
    /// good as what it was planned from ([`PlannedFrom`]).
    fn finish_move(
        &mut self,
        token: u64,
        written: Box<NewDocWritten>,
        read: Result<Arc<FleetRead>, VerbError>,
        reply: RemovalReply,
    ) {
        let Some(account) = self.account.as_mut() else {
            let _ = reply.send(Err(VerbError::NoAccount.into()));
            return;
        };
        let read = match read {
            Ok(read) => read,
            Err(refused) => {
                account.moving = Moving::Unfinished(written);
                let _ = reply.send(Err(refused.into()));
                return;
            }
        };
        let moved = &written.moved.moved;
        if succession::overtaken(moved, &read) {
            account.moving = Moving::Unfinished(written);
            let _ = reply.send(Err(keys_account::fleet::RemovalRefused::MovedOn.into()));
            return self.follow_if_moved();
        }
        // Named there, others may be following it already.
        let mut written = *written;
        if read.view.successor.is_some() {
            written.planned_from = None;
        }
        account.moving = Moving::Removing { token, doc: None };
        self.write_old_doc(token, written, reply);
    }

    /// Runs a move this device was asked to make: removing a device (see
    /// [`crate::SyncService::remove_device`]) or Lost or Stolen (see
    /// [`crate::SyncService::lost_or_stolen`]).
    pub(super) fn run_move(&mut self, request: Asked, reply: RemovalReply) {
        let refuse = |reply: RemovalReply, error: VerbError| {
            let _ = reply.send(Err(error.into()));
        };
        let answer = |reply: RemovalReply, error: RemoveDeviceError| {
            let _ = reply.send(Err(error));
        };
        if let Some(reason) = self.node_unavailable() {
            return refuse(reply, VerbError::NodeUnavailable(reason));
        }
        if self.not_the_named_account(&request) {
            return answer(reply, RemovalRefused::NotTheAccount.into());
        }
        let token = self.next_generation();
        let read = match self.enrolled() {
            Some(_) => self.read_for_move(request.removal_set()),
            None => Err(VerbError::NotEnrolled),
        };
        let Some(account) = self.account.as_mut() else {
            return refuse(reply, VerbError::NoAccount);
        };
        match std::mem::take(&mut account.moving) {
            Moving::Idle => {}
            // Finished only against a read past the move's gate.
            Moving::Unfinished(written) if written.asked == request.key() => {
                return self.finish_move(token, written, read, reply);
            }
            other => {
                account.moving = other;
                return refuse(reply, VerbError::MoveInFlight);
            }
        }
        let Some(ctx) = self.move_ctx() else {
            return refuse(reply, VerbError::NotEnrolled);
        };
        let old = match read {
            Ok(old) => old,
            Err(VerbError::FleetUnread) if self.held_by_unknown_flood(request.removal_set()) => {
                return answer(reply, RemovalRefused::UnknownWritersUnread.into());
            }
            Err(refused) => return refuse(reply, refused),
        };
        let me = match request.mover(&old, ctx.device.device_id()) {
            Ok(me) => me,
            Err(error) => return answer(reply, error),
        };
        let sources = match self.rekey_sources(&old, &request) {
            Ok(sources) => sources,
            Err(refused) => return answer(reply, refused.into()),
        };
        if let Some(vault) = self.rekeyed_under_another_password(&old, &request, &sources) {
            return answer(reply, RemoveDeviceError::PasswordDiffers(vault));
        }
        let accepted_epoch = self.accepted_epoch();
        let Some(account) = self.account.as_mut() else {
            return refuse(reply, VerbError::NoAccount);
        };
        let (doc, listing) = (account.config.doc, Arc::clone(&account.listing));
        let mut planned_from = PlannedFrom::of(request.removal_set(), &old, doc, listing);
        account.moving = Moving::Removing { token, doc: None };
        let old_config = account.config.clone();
        self.account_version += 1;
        let keys = self.keyfile_keys();
        let actor = self.me.clone();
        let node_generation = self.node_generation;
        tokio::spawn(async move {
            let result = async {
                let rekey_from = rekeyed_from(&ctx, &keys, sources).await?;
                if let Some(planned_from) = &mut planned_from {
                    let timeout = ctx.tunables.transport_call_timeout;
                    planned_from
                        .refuse_overtaken(&ctx.transport, timeout)
                        .await?;
                    // From here on this device writes there itself.
                    planned_from.but.insert(AuthorId(me.author_id()));
                }
                let removing = Removing {
                    old,
                    old_config,
                    accepted_epoch,
                    me,
                    request,
                    rekey_from,
                    planned_from,
                };
                succession::write_new_doc(&ctx, removing).await
            }
            .await;
            Self::send(
                &actor,
                Input::RemovalNewDoc {
                    token,
                    node_generation,
                    result: result.map(Box::new),
                    reply,
                },
            );
        });
    }

    /// A removal's new document is written, or the removal failed.
    pub(super) fn removal_new_doc(
        &mut self,
        token: u64,
        node_generation: u64,
        result: Result<Box<NewDocWritten>, RemoveDeviceError>,
        reply: RemovalReply,
    ) {
        let Some(account) = self.account.as_mut().filter(|a| a.moving.is(token)) else {
            // Another account was named, or none, meanwhile: no successor
            // points at the new document, so nobody else will ever join it.
            if let Ok(written) = result {
                self.let_go_of_written(&written, LetGo::Drop);
            }
            let _ = reply.send(Err(VerbError::Superseded.into()));
            return;
        };
        match result {
            Ok(written) => self.write_old_doc(token, *written, reply),
            Err(error) => {
                account.moving = Moving::Idle;
                self.account_version += 1;
                // Asking again needs a newer read.
                account.dirty |= error == RemoveDeviceError::Verb(VerbError::FleetUnread);
                // Rounds held vaults the account indexes while it moved; with
                // no move after all, they publish what they held now.
                self.mark_all_dirty();
                let lost = error
                    == RemoveDeviceError::Verb(VerbError::Transport(TransportError::NodeLost));
                let _ = reply.send(Err(error));
                self.removal_lost_node(node_generation, lost);
            }
        }
    }

    /// A removal's write failed as the node was lost: binds again, unless
    /// that was a node lost long ago, not the one running now.
    fn removal_lost_node(&mut self, node_generation: u64, lost: bool) {
        if lost && node_generation == self.node_generation {
            self.node_lost();
        }
    }

    /// Writes a removal's records into the old document, each at this
    /// device's next sequence there (recorded first), in order: each
    /// remaining device's key and ticket, the successor, the tombstone. None
    /// of them if newer records have overtaken what it was planned from.
    fn write_old_doc(&mut self, token: u64, mut written: NewDocWritten, reply: RemovalReply) {
        if let Some(account) = self.account.as_mut().filter(|a| a.moving.is(token)) {
            account.moving = Moving::Removing {
                token,
                doc: Some(written.moved.moved.doc),
            };
        }
        let Some((transport, _)) = self.bound() else {
            return self.removal_unfinished(
                written,
                VerbError::NodeUnavailable(WaitReason::Suspended),
                reply,
            );
        };
        let mut writes = Vec::with_capacity(written.old_doc.len());
        for record in &written.old_doc {
            match self.seal_fleet(record) {
                Ok(write) => writes.push(write),
                Err(error) => return self.removal_unfinished(written, error, reply),
            }
        }
        let me = self.me.clone();
        let node_generation = self.node_generation;
        let timeout = self.config.tunables.transport_call_timeout;
        tokio::spawn(async move {
            let mut result = match &written.planned_from {
                Some(planned_from) => planned_from.refuse_overtaken(&transport, timeout).await,
                None => Ok(()),
            };
            if result.is_ok() {
                written.tried = true;
                for write in writes {
                    result = write.put(Arc::clone(&transport)).await;
                    if result.is_err() {
                        break;
                    }
                }
            } else {
                // Counted as under way until gone, which would leave the
                // next read owing another.
                drop(writes);
            }
            Self::send(
                &me,
                Input::RemovalOldDoc {
                    token,
                    node_generation,
                    written: Box::new(written),
                    result,
                    reply,
                },
            );
        });
    }

    /// The old document's records are written, or some didn't land, or the
    /// removal was overtaken: then it is let go of, for the next to be
    /// planned from a newer read.
    pub(super) fn removal_old_doc(
        &mut self,
        token: u64,
        node_generation: u64,
        written: NewDocWritten,
        result: Result<(), VerbError>,
        reply: RemovalReply,
    ) {
        let Some(account) = self.account.as_mut().filter(|a| a.moving.is(token)) else {
            // Its successor may have landed: closed, not deleted.
            self.let_go_of_written(&written, LetGo::Leave);
            let _ = reply.send(Err(VerbError::Superseded.into()));
            return;
        };
        match result {
            Ok(()) => {
                let moved = written.moved.moved.clone();
                account.moving = Moving::Ready(Box::new(written.moved));
                account.waited_for.clear();
                self.account_version += 1;
                let _ = reply.send(Ok(moved));
            }
            Err(VerbError::FleetUnread) => {
                account.moving = Moving::Idle;
                account.dirty = true;
                self.account_version += 1;
                self.mark_all_dirty();
                self.let_go_of_written(
                    &written,
                    if written.tried {
                        LetGo::Leave
                    } else {
                        LetGo::Drop
                    },
                );
                let _ = reply.send(Err(VerbError::FleetUnread.into()));
            }
            Err(error) => {
                let lost = error == VerbError::Transport(TransportError::NodeLost);
                self.removal_unfinished(written, error, reply);
                self.removal_lost_node(node_generation, lost);
            }
        }
    }

    /// Keeps a removal whose old document's records didn't all land, so
    /// asking again writes them again, and says why.
    fn removal_unfinished(
        &mut self,
        written: NewDocWritten,
        error: VerbError,
        reply: RemovalReply,
    ) {
        if let Some(account) = self.account.as_mut() {
            account.moving = Moving::Unfinished(Box::new(written));
            self.account_version += 1;
        } else {
            // No account to finish it for: the successor may not have
            // landed, so the new document is closed, not deleted.
            self.let_go_of_written(&written, LetGo::Leave);
        }
        let _ = reply.send(Err(error.into()));
    }

    /// After a read: follows the successor it names, if this device opens
    /// one (above the epoch it accepted) and isn't moving already. A removal
    /// of its own cut short follows too: to its own successor, which puts
    /// back a tombstone that didn't land, or to another, letting its own new
    /// document go.
    pub(super) fn follow_if_moved(&mut self) {
        self.give_way_if_outranked();
        let Some(ctx) = self.move_ctx() else {
            return;
        };
        let accepted = self.accepted_epoch();
        let token = self.next_generation();
        let node_generation = self.node_generation;
        // A settled account, or one already moving, asks for no read.
        let at_rest = self
            .account
            .as_ref()
            .is_some_and(|account| matches!(account.moving, Moving::Idle | Moving::Unfinished(_)));
        if !at_rest || !self.read_names_successor() {
            return;
        }
        let Ok(read) = self.read_to_move_from(RemovalSet::Removed) else {
            return;
        };
        let fleet_doc = self.fleet_doc();
        let Some(account) = self.account.as_ref() else {
            return;
        };
        let unfinished = match &account.moving {
            Moving::Idle => None,
            Moving::Unfinished(written) => Some(written.clone()),
            _ => return,
        };
        if read.view.successor.is_none() {
            return;
        }
        let (old_config, yes) = (account.config.clone(), account.yes);
        // A device the old identity key removed and the recovery key
        // reinstated is no current device here, but it is enrolled.
        let me_id = ctx.device.device_id();
        let Some(me) = read
            .view
            .enrolled
            .iter()
            .find(|enrolment| enrolment.device_id() == me_id)
            .cloned()
        else {
            return;
        };
        // A new recovery code the old one signed is followed as any other
        // move; one it didn't, with the user's yes.
        let Ok(followed) = read.view.open_move(
            succession::epoch_at(&read.view, accepted),
            &ctx.device,
            yes.as_ref(),
            |ticket| ctx.transport.write_access(ticket),
        ) else {
            return;
        };
        // Never to a document the core already holds as the account's, the
        // one it serves, or a vault's.
        let new_doc = DocId(followed.doc_id);
        if Some(new_doc) == fleet_doc
            || Some(new_doc) == self.serving
            || self.holder_of(new_doc).is_some()
        {
            return;
        }
        if let Some(account) = self.account.as_mut() {
            account.moving = Moving::Following {
                token,
                doc: new_doc,
            };
        }
        // An unfinished removal followed to another's document is let go
        // of; followed to its own, it is taken up as any move is, and its
        // re-keyed vaults' new documents stay for the members to take up.
        if let Some(left) = unfinished.filter(|left| left.moved.moved.doc != new_doc) {
            self.let_go_of_written(&left, LetGo::Leave);
        }
        let me_tx = self.me.clone();
        tokio::spawn(async move {
            let result = succession::follow(&ctx, &read, &old_config, followed, &me).await;
            Self::send(
                &me_tx,
                Input::Followed {
                    token,
                    node_generation,
                    result: result.map(Box::new),
                },
            );
        });
    }

    /// What a new recovery code waiting in the account's document asks this
    /// device's user ([`crate::AccountStatus::new_recovery_code`]).
    pub(super) fn new_recovery_code_asks(&self) -> Option<RecoveryChangeAsks> {
        let (_, device) = self.enrolled()?;
        let account = self.account.as_ref()?;
        let (read, _) = account.read.as_ref()?;
        let me = device.device_id();
        let answered = (account.yes.as_ref()).is_some_and(|yes| read.view.is_answered(&me, yes));
        (matches!(account.moving, Moving::Idle) && !answered)
            .then(|| read.view.recovery_change_asks(&me))?
    }

    /// Takes the user's `yes` to a new recovery code waiting in the
    /// account's document, and follows it once the read is enough to (see
    /// [`crate::SyncService::follow_new_recovery_code`]).
    pub(super) fn follow_new_recovery_code(
        &mut self,
        yes: RecoveryChangeYes,
    ) -> Result<(), RemoveDeviceError> {
        if let Some(reason) = self.node_unavailable() {
            return Err(VerbError::NodeUnavailable(reason).into());
        }
        let me = match self.enrolled() {
            Some((_, device)) => device.device_id(),
            None => return Err(VerbError::NotEnrolled.into()),
        };
        let account = self.account.as_mut().ok_or(VerbError::NoAccount)?;
        let (read, _) = account.read.as_ref().ok_or(VerbError::FleetUnread)?;
        if !read.view.is_answered(&me, &yes) {
            return Err(RemovalRefused::NotTheRecoveryKey.into());
        }
        account.yes = Some(yes);
        self.account_version += 1;
        self.follow_if_moved();
        Ok(())
    }

    /// Lets go of a move waiting for the client once the document it leaves
    /// follows a replacement that outranks it instead
    /// ([`succession::outranked`]), which every device still on that document
    /// follows. From then on the client is handed that one; one that had
    /// already read the move let go of may still name it, and is then on
    /// that move.
    ///
    /// So goes a removal left unfinished once a new recovery code waits for
    /// the user's yes there: it can't finish, and would keep the question,
    /// and Lost or Stolen as its answer, from the user.
    fn give_way_if_outranked(&mut self) {
        let outranked = |account: &AccountSlot| {
            let Some((read, _)) = &account.read else {
                return false;
            };
            match &account.moving {
                Moving::Ready(waiting) => succession::outranked(&waiting.moved, read),
                Moving::Unfinished(left) => {
                    let change = read.view.replacing.as_ref();
                    left.moved.moved.replacement.is_none()
                        && change.is_some_and(|change| change.needs_yes())
                }
                _ => false,
            }
        };
        let Some(account) = self.account.as_mut().filter(|a| outranked(a)) else {
            return;
        };
        let left = std::mem::take(&mut account.moving).docs();
        self.account_version += 1;
        for doc in left {
            self.let_go_of(doc, LetGo::Leave);
        }
    }

    /// A follow is done, or failed: one that failed is tried again on the
    /// next read, which comes on back-off.
    pub(super) fn followed(
        &mut self,
        token: u64,
        node_generation: u64,
        result: Result<Box<Followed>, VerbError>,
    ) {
        if result.as_ref().err() == Some(&VerbError::Transport(TransportError::NodeLost)) {
            if let Some(account) = self.account.as_mut().filter(|a| a.moving.is(token)) {
                account.moving = Moving::Idle;
            }
            // A node lost long ago, not the one running now.
            if node_generation == self.node_generation {
                self.node_lost();
            }
            return;
        }
        let tunables = self.config.tunables.clone();
        let Some(account) = self.account.as_mut().filter(|a| a.moving.is(token)) else {
            // Another account was named, or none, meanwhile: the document
            // joined isn't this device's to sync.
            if let Ok(followed) = result {
                self.let_go_of(followed.moved.moved.doc, LetGo::Leave);
            }
            return;
        };
        if let Ok(followed) = result {
            let Followed { moved, tombstones } = *followed;
            account.moving = Moving::Ready(Box::new(moved));
            self.copy_tombstones(&tombstones);
            // The document may have been read again while this ran, and name
            // another by now.
            self.follow_if_moved();
        } else {
            let joined = account.moving.doc();
            account.moving = Moving::Idle;
            account.read_retry_at = Some(account.back_off(&tunables));
            // Joined again on the next try.
            if let Some(joined) = joined {
                self.let_go_of(joined, LetGo::Leave);
            }
        }
        self.account_version += 1;
    }

    /// Copies into the account's document (the one being left) the
    /// account's tombstones the new one has and it lacks: a removal stopped
    /// after its successor but before its tombstone otherwise leaves the
    /// removed device current there. Best effort, by every device that
    /// follows; an account-signed record counts whoever writes it.
    fn copy_tombstones(&mut self, tombstones: &[keys_account::fleet::FleetRecord]) {
        let Some((transport, _)) = self.bound() else {
            return;
        };
        let mut writes = Vec::with_capacity(tombstones.len());
        for record in tombstones {
            match self.seal_fleet(record) {
                Ok(write) => writes.push(write),
                Err(_) => return,
            }
        }
        if writes.is_empty() {
            return;
        }
        tokio::spawn(async move {
            for write in writes {
                if write.put(Arc::clone(&transport)).await.is_err() {
                    break;
                }
            }
        });
    }

    /// The move the client names with `config`, if it is the one waiting:
    /// it is taken up, its epoch accepted and the moment kept, and the
    /// document it leaves served on (see [`Self::serve_previous`]).
    pub(super) fn take_up_move(&mut self, moved: &Moved, from: DocId) {
        self.state.fleet = Some(FleetRecord {
            last_sequence: moved.last_sequence,
            accepted_epoch: Some(moved.moved.epoch),
            took_up_at_ms: Some(self.now_ms()),
            // The friendships move with the account, their documents as
            // they are.
            friendships: self
                .state
                .fleet
                .take()
                .map(|left| left.friendships)
                .unwrap_or_default(),
            ..FleetRecord::new(moved.moved.doc)
        });
        self.state_changed();
        // A document served for an earlier move is let go of: the one this
        // move leaves takes its place. Unbound, nothing is open to serve;
        // the first read once bound opens it.
        let left = self.serving.take();
        if self.bound().is_some() {
            self.serving = Some(from);
        }
        if let Some(left) = left {
            self.let_go_of(left, LetGo::Leave);
        }
    }

    /// Answers `reply` once the state file holds a move just taken up and
    /// this device's keys have been read again: a client stores the move in
    /// place of its old fleet key and document only then, so a crash before
    /// either finds the old document and its successor again.
    pub(super) fn reply_once_durable(&mut self, reply: Reply<()>) {
        let durable = self.made_durable();
        let (keys_tx, keys_rx) = oneshot::channel();
        self.refresh_device_keys(vec![keys_tx]);
        tokio::spawn(async move {
            let keys = keys_rx.await.unwrap_or(Err(VerbError::ShutDown));
            let answer = if durable.await {
                keys
            } else {
                Err(VerbError::StateUnwritable)
            };
            let _ = reply.send(answer);
        });
    }

    /// Serves the document the account moved here from (the latest complete
    /// read's [`keys_account::fleet::FleetView::previous`]) while any
    /// current device hasn't yet said what it is here, its own word, which
    /// it carries over as it follows, or while the move this device took up
    /// is younger than [`crate::Tunables::previous_doc_serve_window`]; then
    /// lets it go. Keeping it open lets a device that was offline during the
    /// move follow from whichever device is online, and a device the move
    /// removed read that it was removed, even when the device that removed
    /// it is the only one left.
    pub(super) fn serve_previous(&mut self) {
        let Some((transport, _)) = self.bound() else {
            return;
        };
        let within_window = self.serve_window_left().is_some();
        let Some(read) = self.complete_read() else {
            return;
        };
        let wanted = read
            .view
            .previous
            .filter(|_| within_window || !read.view.yet_to_follow().is_empty())
            .map(DocId)
            // Never the account's document or a vault's: letting it go
            // later would stop it syncing.
            .filter(|doc| Some(*doc) != self.fleet_doc() && self.holder_of(*doc).is_none());
        if wanted == self.serving {
            return;
        }
        let left = self.serving.take();
        self.serving = wanted;
        if let Some(left) = left {
            // Left, not dropped, even past the window: a client that crashed
            // before storing the move names the old document again at its
            // next launch, however late, and reads the successor from this
            // device's own copy.
            self.let_go_of(left, LetGo::Leave);
        }
        // Not in the store (joined by another route, or dropped): there is
        // nothing to serve.
        if let Some(old) = wanted {
            let timeout = self.config.tunables.transport_call_timeout;
            tokio::spawn(async move {
                let _ = tokio::time::timeout(timeout, transport.open_doc(old)).await;
            });
        }
    }

    /// How long the document the move this device took up left is still
    /// served for, whoever has followed: `None` once the window has closed,
    /// or with no move taken up. By the wall clock, as the time it was
    /// taken up must survive a restart; [`Self::check_serve_window`] keeps
    /// a clock that was ahead, or was set back, from stretching it.
    pub(super) fn serve_window_left(&self) -> Option<Duration> {
        let took_up_at = self.state.fleet.as_ref()?.took_up_at_ms?;
        let window = self.config.tunables.previous_doc_serve_window;
        let window_ms = u64::try_from(window.as_millis()).unwrap_or(u64::MAX);
        let now = self.now_ms();
        let ends = took_up_at.saturating_add(window_ms);
        (ends > now).then(|| Duration::from_millis(ends - now))
    }

    /// On every pass: a move taken up at a time the clock hasn't reached
    /// (it was ahead then, or has been set back since) counts as taken up
    /// now, so the window never runs longer than itself from a clock that
    /// is right; and once the window has closed, the document served for
    /// the move is let go, unless a device still to follow keeps it served
    /// (decided by a complete read: without one it waits for the next).
    pub(super) fn check_serve_window(&mut self) {
        let now = self.now_ms();
        if let Some(fleet) = self.state.fleet.as_mut()
            && fleet.took_up_at_ms.is_some_and(|at| at > now)
        {
            fleet.took_up_at_ms = Some(now);
            self.state_changed();
        }
        if self.serving.is_some() && self.serve_window_left().is_none() {
            self.serve_previous();
        }
    }

    /// Whether the core still syncs `doc`: the account's, the one its fleet
    /// record is for, one served or moved to, or a vault's.
    pub(super) fn still_wanted(&self, doc: DocId) -> bool {
        Some(doc) == self.fleet_doc()
            || self
                .state
                .fleet
                .as_ref()
                .is_some_and(|fleet| fleet.doc == doc)
            || self.serving == Some(doc)
            || self.account.as_ref().and_then(|a| a.moving.doc()) == Some(doc)
            || self.is_a_friendships(doc)
            || self.holder_of(doc).is_some()
    }

    /// Lets go of a removal's new fleet document and its re-keyed vaults'
    /// new documents, which only it names.
    fn let_go_of_written(&self, written: &NewDocWritten, how: LetGo) {
        for doc in written.docs() {
            self.let_go_of(doc, how);
        }
    }

    /// Lets go of `doc` in the background, unless the core still syncs it
    /// ([`Self::still_wanted`]) or no node is bound to hold it.
    pub(super) fn let_go_of(&self, doc: DocId, how: LetGo) {
        if self.still_wanted(doc) {
            return;
        }
        let Some((transport, _)) = self.bound() else {
            return;
        };
        let timeout = self.config.tunables.transport_call_timeout;
        tokio::spawn(async move {
            let _ = match how {
                LetGo::Leave => tokio::time::timeout(timeout, transport.leave_doc(doc)).await,
                LetGo::Drop => tokio::time::timeout(timeout, transport.drop_doc(doc)).await,
            };
        });
    }

    /// Whether a move is under way or waits to be named.
    pub(super) fn move_pending(&self) -> bool {
        self.account
            .as_ref()
            .is_some_and(|account| !matches!(account.moving, Moving::Idle))
    }

    /// Why nothing is written to the account's document now, if so
    /// ([`VerbError::MoveInFlight`]): a move is under way or waits, or the
    /// latest read, complete or not, names a successor, so a write there
    /// would land in the document being left. Of one that lands there
    /// anyway (before any read has shown the successor), a follow carries
    /// over what `carry_over` carries: this device's holdings, invites and
    /// what it is, where newer than its copy in the new document, and its
    /// word on People, where that lacks it.
    pub(super) fn fleet_write_refused(&self) -> Option<VerbError> {
        self.moving_on()
    }

    /// [`VerbError::MoveInFlight`] if a move is under way or waits, or the
    /// latest read, complete or not, names a successor.
    pub(super) fn moving_on(&self) -> Option<VerbError> {
        self.account.as_ref()?;
        (self.move_pending() || self.read_names_successor()).then_some(VerbError::MoveInFlight)
    }

    /// Whether the latest read, complete or not, names a successor.
    fn read_names_successor(&self) -> bool {
        self.account
            .as_ref()
            .and_then(|account| account.read.as_ref())
            .is_some_and(|(read, _)| read.view.successor.is_some())
    }

    /// Why the documents the account may be moving to aren't all known yet,
    /// if so: a move under way or waiting, a read naming a successor, or no
    /// complete read yet ([`VerbError::FleetUnread`]).
    pub(super) fn account_unsettled(&self) -> Option<VerbError> {
        self.account.as_ref()?;
        self.moving_on().or_else(|| {
            self.complete_read()
                .is_none()
                .then_some(VerbError::FleetUnread)
        })
    }

    /// Forgets the account; see [`crate::SyncService::forget_account`].
    pub(super) fn forget_account(&mut self, reply: Reply<()>) {
        if self.account.as_ref().is_some_and(|account| {
            matches!(
                account.moving,
                Moving::Removing { .. } | Moving::Following { .. }
            )
        }) {
            let _ = reply.send(Err(VerbError::MoveInFlight));
            return;
        }
        let Some((transport, _)) = self.bound() else {
            let reason = self.node_unavailable().unwrap_or(WaitReason::Suspended);
            let _ = reply.send(Err(VerbError::NodeUnavailable(reason)));
            return;
        };
        // A move's new document is left, not dropped (unnaming the account
        // below lets go of it): its successor may have landed, and this
        // device's copy may be the only one yet.
        let mut docs: Vec<DocId> = self
            .fleet_doc()
            .into_iter()
            .chain(self.state.fleet.as_ref().map(|fleet| fleet.doc))
            .chain(self.friendship_docs().collect::<Vec<_>>())
            .chain(self.serving.take())
            .collect();
        docs.sort_unstable();
        docs.dedup();
        if let Err(error) = self.set_account(None) {
            let _ = reply.send(Err(error));
            return;
        }
        if self.state.fleet.take().is_some() {
            self.state_changed();
        }
        // The ids handed out to index vaults under were this account's.
        for record in self.state.vaults.values_mut() {
            if record.to_index.take().is_some() {
                self.state_dirty = true;
            }
        }
        let durable = self.made_durable();
        let secret = self.binder.new_node_secret();
        let identity = Arc::clone(&self.host.identity);
        let gate = self.gate.clone();
        let tunables = self.config.tunables.clone();
        let me = self.me.clone();
        tokio::spawn(async move {
            let result = async {
                // Dropped whether or not the state file took the change: the
                // account is gone from memory, so asking again finds nothing
                // to drop.
                let timeout = tunables.transport_call_timeout;
                for doc in docs {
                    let _ = tokio::time::timeout(timeout, transport.drop_doc(doc)).await;
                }
                if !durable.await {
                    return Err(VerbError::StateUnwritable);
                }
                tokio::time::timeout(timeout, transport.replace_author())
                    .await
                    .unwrap_or(Err(TransportError::Failed))
                    .map_err(VerbError::Transport)?;
                let secret = secret.map_err(VerbError::Transport)?;
                let copy = NodeSecret::new(Zeroizing::new(secret.expose().to_vec()));
                match gate
                    .call(
                        None,
                        Trait::Identity,
                        tunables.foreign_call_timeout,
                        move || identity.store(&copy),
                    )
                    .await
                {
                    Called::Done(Ok(())) => Ok(()),
                    _ => Err(VerbError::NodeUnavailable(WaitReason::IdentityFailed)),
                }
            }
            .await;
            Self::send(&me, Input::Forgotten { result, reply });
        });
    }

    /// The account is forgotten: the node binds again under its new
    /// identity, and with the new author, so it comes back under ids no
    /// account has seen.
    pub(super) fn forgotten(&mut self, result: Result<(), VerbError>, reply: Reply<()>) {
        // Bound or binding, the node may run under the old identity or a
        // replaced author it hasn't picked up, whether or not every step
        // succeeded: bind it again, from whatever identity is stored.
        if matches!(self.node, Node::Bound { .. } | Node::Binding { .. }) {
            self.unbind();
        }
        let _ = reply.send(result);
    }
}

/// Where this device holds a vault a move re-keys: the document, and the
/// client's vault synced there.
pub(super) struct RekeySource {
    vault_id: FleetVaultId,
    doc: DocId,
    vault: VaultId,
}

/// What each source's move is proven from and its password goes on as: the
/// access to its document, from the node, and what it opens with, from the key
/// provider. A vault that opens without a keyfile can't be in the account's
/// index, so it has none to prove with ([`VerbError::KeyfileRequired`]).
async fn rekeyed_from<T: Transport>(
    ctx: &Ctx<T>,
    keys: &KeyfileKeys,
    sources: Vec<RekeySource>,
) -> Result<Vec<RekeyFrom>, RemoveDeviceError> {
    let timeout = ctx.tunables.transport_call_timeout;
    let mut from = Vec::with_capacity(sources.len());
    for source in sources {
        let factors = keys
            .factors(&source.vault)
            .await?
            .ok_or(VerbError::KeyfileRequired)?;
        let (_, access) = doc_ticket(timeout, &*ctx.transport, source.doc).await?;
        from.push(RekeyFrom {
            vault_id: source.vault_id,
            access,
            factors,
        });
    }
    Ok(from)
}
