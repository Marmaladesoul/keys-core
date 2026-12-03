//! The account moving to a new fleet document: a device removed by this
//! one, and a move made by another device, followed here.
//!
//! A removed device holds the fleet key and the document's write ticket,
//! and neither can be taken back, so removing it moves the account to a new
//! document under a new key ([`keys_account::fleet::removal`]).
//!
//! # Removing
//!
//! [`crate::SyncService::remove_device`] plans the removal from the latest
//! complete read of the fleet document at the epoch this device accepted,
//! then writes in the order a stopped removal is safe in: the new document
//! whole (made here, under a fresh key), then this device's own word there
//! ([`carry_over`]), then the old document's records (each remaining
//! device's sealed key and ticket, this one's included, then the successor,
//! then the tombstone). Until the tombstone is in, nothing has changed for
//! the client: the call failed, and asking again writes the same old
//! document's records again.
//!
//! # Following
//!
//! A read of the fleet document that names a successor this device opens
//! (sealed to it by a current device, above the epoch it accepted, to a key
//! and document the account's check names) joins the new document, reads it
//! until the removal's records are there, and writes this device's own word
//! into it, locked or not: its name and kind, its holdings and its invites
//! (the secrets of the vaults it holds are sealed again once the app is
//! unlocked, as the client's own write).
//!
//! # The client's part
//!
//! Either way the move ends as a [`FleetMove`] in the account's status: the
//! new document, its key, its epoch, and under Lost or Stolen the account's
//! new identity key. The client names it ([`crate::SyncService::set_account`]
//! with the new document, key and identity), and only once that returns
//! `Ok` stores them in place of the old ones. Naming the very move is what
//! makes the core take it up, accepting its epoch, and the call returns
//! only once that is on disk. Until the client has stored the move it still
//! names the old document after a crash, whose next read finds the
//! successor again; so a crash at any point costs nothing.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use keys_account::DeviceEnrolment;
use keys_account::fleet::{
    DeviceId as FleetDeviceId, FleetRead, FleetRecord as AccountRecord, FollowedSuccessor,
    NewFleet, RekeyProof, RekeyProofMessage, RekeyedVault, RemovalPlan, RemovalRefused, Remover,
    VaultId as FleetVaultId, carry_over, plan_removal,
};
use keys_pairing::keys::PUBLIC_KEY_BYTES;
use keys_pairing::vault_seal::KEYFILE_KEY_BYTES;
use keys_pairing::{AccountKeys, DeviceSyncKeys, DeviceVaultKey, FleetKey};
use zeroize::Zeroizing;

use crate::config::{Clock, Tunables};
use crate::fleet::{self, AccountConfig, FetchedCache, ReadFailure, ReadInput};
use crate::ids::{AuthorId, DocId};
use crate::service::VerbError;
use crate::transport::{Transport, TransportError};

/// The account moved to a new fleet document, by a removal run on this
/// device or one it followed: what the client names, then stores in place
/// of its fleet key and document.
#[derive(Clone)]
pub struct FleetMove {
    /// The new fleet document.
    pub doc: DocId,
    /// Its fleet key.
    pub fleet_key: Arc<FleetKey>,
    /// Its fleet epoch.
    pub epoch: u64,
    /// The account's new identity public key, if Lost or Stolen replaced
    /// it: the new document is read as that identity's.
    pub new_identity: Option<[u8; PUBLIC_KEY_BYTES]>,
}

impl fmt::Debug for FleetMove {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FleetMove")
            .field("doc", &self.doc)
            .field("epoch", &self.epoch)
            .field("new_identity", &self.new_identity.is_some())
            .finish_non_exhaustive()
    }
}

impl FleetMove {
    /// Whether `config` names this move: its document, under its key, as
    /// its identity (`identity` when the move keeps the account's).
    pub(crate) fn named_by(
        &self,
        config: &AccountConfig,
        identity: [u8; PUBLIC_KEY_BYTES],
    ) -> bool {
        // One document has one key: the key's check of the document tells
        // two keys apart without comparing secrets.
        config.doc == self.doc
            && config.fleet_key.successor_check(&self.doc.0)
                == self.fleet_key.successor_check(&self.doc.0)
            && config.identity == self.new_identity.unwrap_or(identity)
    }
}

/// A vault the device removing another re-keys: its id in the account, its
/// new keyfile's key, and the remaining devices the user chose as its
/// members (this device among them). The removal makes the vault's new
/// document; each member, this device included, then takes the re-key up
/// ([`crate::rekey`]), changing its own copy of the vault to the new
/// keyfile.
pub struct RekeyedVaultInput {
    pub vault_id: FleetVaultId,
    pub keyfile_key: Zeroizing<[u8; KEYFILE_KEY_BYTES]>,
    pub members: Vec<FleetDeviceId>,
}

/// What removing a device takes: the device, the account's keys and this
/// device's vault key (removal is a user-present act, so the app is
/// unlocked), and the vaults it re-keys or writes off. Every other vault
/// this device keeps as a device that follows the move does: the new
/// document carries its members over, and once the move is named,
/// [`crate::SyncService::take_part`] seals it again to this device there.
pub struct RemoveDevice {
    /// The device to remove.
    pub removed: FleetDeviceId,
    pub account: Arc<AccountKeys>,
    pub vault_key: Arc<DeviceVaultKey>,
    /// Every vault the removed device may hold that isn't written off.
    pub rekeyed: Vec<RekeyedVaultInput>,
    /// Vaults only the removed device held, which leave the account: the
    /// user's confirmation of each by name.
    pub written_off: Vec<FleetVaultId>,
}

impl fmt::Debug for RemoveDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoveDevice")
            .field("rekeyed", &self.rekeyed.len())
            .field("written_off", &self.written_off.len())
            .finish_non_exhaustive()
    }
}

/// Why a removal didn't finish.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RemoveDeviceError {
    /// The removal can't run as asked; nothing was written to the old
    /// document.
    #[error(transparent)]
    Refused(#[from] RemovalRefused),
    /// The verb failed; ask again. Once the new document is written, asking
    /// again to remove the same device writes the same old document's
    /// records again.
    #[error(transparent)]
    Verb(#[from] VerbError),
}

/// A move made, to hand the client once the old document has what it
/// needs.
#[derive(Debug, Clone)]
pub(crate) struct Moved {
    pub(crate) moved: FleetMove,
    /// This device's last sequence in the new document.
    pub(crate) last_sequence: Option<u64>,
}

/// A move followed: the move, and the account's tombstones the new
/// document has that the old one lacks (a removal stopped after its
/// successor but before its tombstone), for this device to copy into the
/// old document. An account-signed record counts whoever writes it.
pub(crate) struct Followed {
    pub(crate) moved: Moved,
    pub(crate) tombstones: Vec<AccountRecord>,
}

/// A removal with the new document written: what remains is to write the
/// old document's records.
#[derive(Debug, Clone)]
pub(crate) struct NewDocWritten {
    pub(crate) removed: FleetDeviceId,
    pub(crate) old_doc: Vec<AccountRecord>,
    pub(crate) moved: Moved,
    /// The re-keyed vaults' new documents, which go where the new fleet
    /// document goes: only it names them.
    pub(crate) vault_docs: Vec<DocId>,
}

impl NewDocWritten {
    /// The documents only this removal names: its new fleet document and
    /// its re-keyed vaults' new documents.
    pub(crate) fn docs(&self) -> impl Iterator<Item = DocId> + '_ {
        std::iter::once(self.moved.moved.doc).chain(self.vault_docs.iter().copied())
    }
}

/// What a move's writes and reads run with.
pub(crate) struct Ctx<T> {
    pub(crate) transport: Arc<T>,
    pub(crate) device: Arc<DeviceSyncKeys>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) tunables: Tunables,
}

impl<T: Transport> Ctx<T> {
    /// The document a write ticket is for.
    fn write_document(&self, ticket: &[u8]) -> Option<[u8; 32]> {
        self.transport
            .write_ticket_document(ticket)
            .map(|doc| doc.0)
    }

    /// Seals `records` in order as this device's under `config`, at the
    /// sequences after `last`, and writes each: the last sequence used.
    ///
    /// A new document's sequences aren't on disk before they are written:
    /// they come from the clock, and the move hands the last one to the
    /// state file, so a later write there goes on from it.
    async fn write(
        &self,
        config: &AccountConfig,
        records: &[AccountRecord],
        mut last: Option<u64>,
    ) -> Result<Option<u64>, VerbError> {
        for record in records {
            let sequence =
                fleet::next(last, self.clock.now_micros()).ok_or(VerbError::SequenceExhausted)?;
            let sealed = fleet::seal(config, &self.device, sequence, record)?;
            fleet::put(
                Arc::clone(&self.transport),
                config.doc,
                sealed,
                self.tunables.transport_call_timeout,
            )
            .await?;
            last = Some(sequence);
        }
        Ok(last)
    }

    /// Reads `config`'s document, with nothing kept, until a complete read
    /// says it is `ready`, trying again until the follow deadline:
    /// [`VerbError::FleetUnread`] if it never does.
    async fn read_until(
        &self,
        config: &AccountConfig,
        known: &BTreeSet<AuthorId>,
        ready: impl Fn(&FleetRead) -> bool,
    ) -> Result<FleetRead, VerbError> {
        let deadline = tokio::time::Instant::now() + self.tunables.fleet_follow_deadline;
        let mut previous = Arc::new(FetchedCache::new());
        loop {
            let input = ReadInput {
                config: config.clone(),
                kept: Vec::new(),
                known: known.clone(),
                previous: Arc::clone(&previous),
                call_timeout: self.tunables.transport_call_timeout,
                deadline: self.tunables.fleet_read_deadline,
            };
            match fleet::read(Arc::clone(&self.transport), input).await {
                Ok(outcome) => {
                    if !outcome.incomplete && !outcome.too_many && ready(&outcome.read) {
                        return Ok(outcome.read);
                    }
                    previous = Arc::new(outcome.fetched);
                }
                Err(ReadFailure::Transport(TransportError::NodeLost)) => {
                    return Err(VerbError::Transport(TransportError::NodeLost));
                }
                Err(_) => {}
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(VerbError::FleetUnread);
            }
            tokio::time::sleep(self.tunables.fleet_read_interval).await;
        }
    }
}

/// The writers a new document is read under first: the old document's
/// current devices', and this node's.
fn known_writers<T: Transport>(ctx: &Ctx<T>, old: &FleetRead) -> BTreeSet<AuthorId> {
    old.view
        .devices
        .iter()
        .map(|device| AuthorId(device.enrolment.author_id()))
        .chain(std::iter::once(ctx.transport.author_id()))
        .collect()
}

/// The accepted epoch keys-account takes for a device that has accepted
/// no move: the account's first document's, which keys-account counts as
/// epoch 0, so only that document is in step with it and any successor is
/// above it.
const NO_EPOCH_ACCEPTED: u64 = 0;

/// The accepted epoch as keys-account takes it.
pub(crate) fn epoch_floor(accepted: Option<u64>) -> u64 {
    accepted.unwrap_or(NO_EPOCH_ACCEPTED)
}

/// A removal from the old document, as read.
pub(crate) struct Removing {
    /// The latest complete read of the old document, and the account as
    /// named for it.
    pub(crate) old: Arc<FleetRead>,
    pub(crate) old_config: AccountConfig,
    pub(crate) accepted_epoch: Option<u64>,
    /// This device's enrolment in that read.
    pub(crate) me: DeviceEnrolment,
    pub(crate) request: RemoveDevice,
}

/// A removal planned: the new fleet document, the plan, the new key and the
/// re-keyed vaults' new documents.
struct Planned {
    doc: DocId,
    plan: RemovalPlan,
    key: FleetKey,
    vault_docs: Vec<DocId>,
}

/// Makes the new fleet document and each re-keyed vault's, and plans the
/// removal into them. A refused plan leaves nothing behind: the new
/// documents go.
async fn plan<T: Transport>(
    ctx: &Ctx<T>,
    removing: &Removing,
) -> Result<Planned, RemoveDeviceError> {
    let Removing {
        old,
        accepted_epoch,
        me,
        request,
        ..
    } = removing;
    let timeout = ctx.tunables.transport_call_timeout;
    let new_doc = within(timeout, ctx.transport.create_doc()).await?;
    let mut vault_docs = Vec::with_capacity(request.rekeyed.len());
    let planned = async {
        let ticket = Zeroizing::new(
            within(timeout, ctx.transport.share_ticket(new_doc))
                .await?
                .into_bytes(),
        );
        // Never the old key, which the removed device holds: it is made
        // here, fresh.
        let new_key = FleetKey::generate().map_err(|_| VerbError::Unsealable)?;
        let mut tickets = Vec::with_capacity(request.rekeyed.len());
        for _ in &request.rekeyed {
            let doc = within(timeout, ctx.transport.create_doc()).await?;
            vault_docs.push(doc);
            let ticket = within(timeout, ctx.transport.share_ticket(doc)).await?;
            tickets.push(Zeroizing::new(ticket.into_bytes()));
        }
        let mut proofs = Vec::with_capacity(request.rekeyed.len());
        for (vault, doc) in request.rekeyed.iter().zip(&vault_docs) {
            proofs.push(prove_move(ctx, old, vault.vault_id, *doc).await?);
        }
        let rekeyed: Vec<RekeyedVault<'_>> = request
            .rekeyed
            .iter()
            .zip(&vault_docs)
            .zip(&tickets)
            .zip(proofs)
            .map(|(((vault, doc), ticket), proof)| RekeyedVault {
                vault_id: vault.vault_id,
                doc_id: doc.0,
                ticket,
                keyfile_key: &vault.keyfile_key,
                members: vault.members.clone(),
                proof,
            })
            .collect();
        let plan = plan_removal(
            &old.view,
            epoch_floor(*accepted_epoch),
            &request.removed,
            &Remover {
                account: &request.account,
                enrolment: me,
                vault_key: &request.vault_key,
            },
            &NewFleet {
                key: &new_key,
                doc_id: new_doc.0,
                ticket: &ticket,
            },
            &rekeyed,
            &request.written_off,
            |ticket| ctx.write_document(ticket),
        )?;
        Ok::<_, RemoveDeviceError>((plan, new_key))
    }
    .await;
    match planned {
        Ok((plan, key)) => Ok(Planned {
            doc: new_doc,
            plan,
            key,
            vault_docs,
        }),
        Err(error) => {
            // Nobody has their tickets: they can go.
            drop_all(ctx, new_doc, &vault_docs).await;
            Err(error)
        }
    }
}

/// The proof, signed with the write secret of the document `old` indexes
/// `vault_id` at, that the vault moves to `new_doc`. A document this device
/// doesn't have is one it doesn't hold the vault at:
/// [`RemovalRefused::NotHeldByRemover`].
async fn prove_move<T: Transport>(
    ctx: &Ctx<T>,
    old: &FleetRead,
    vault_id: FleetVaultId,
    new_doc: DocId,
) -> Result<RekeyProof, RemoveDeviceError> {
    let from_doc = old
        .view
        .vaults
        .iter()
        .find(|v| v.vault_id == vault_id)
        .ok_or(RemovalRefused::UnknownVault(vault_id))?
        .doc_id;
    let message = RekeyProofMessage::new(&vault_id, &new_doc.0);
    let proved = within(
        ctx.tunables.transport_call_timeout,
        ctx.transport.prove_rekey(DocId(from_doc), message),
    )
    .await;
    match proved {
        Ok(signature) => Ok(RekeyProof {
            from_doc,
            signature,
        }),
        Err(VerbError::Transport(TransportError::DocMissing)) => {
            Err(RemovalRefused::NotHeldByRemover(vault_id).into())
        }
        Err(e) => Err(e.into()),
    }
}

/// Drops a removal's new fleet document and its re-keyed vaults' new
/// documents, which nobody else holds the tickets of.
async fn drop_all<T: Transport>(ctx: &Ctx<T>, doc: DocId, vault_docs: &[DocId]) {
    let timeout = ctx.tunables.transport_call_timeout;
    for doc in std::iter::once(&doc).chain(vault_docs) {
        let _ = within(timeout, ctx.transport.drop_doc(*doc)).await;
    }
}

/// Plans the removal, makes the new document and writes it whole, with
/// this device's own word in it: what remains is the old document's
/// records. A refused plan writes nothing; a removal that fails before
/// returning lets the new document go (nobody else holds its ticket).
pub(crate) async fn write_new_doc<T: Transport>(
    ctx: &Ctx<T>,
    removing: Removing,
) -> Result<NewDocWritten, RemoveDeviceError> {
    let planned = plan(ctx, &removing).await?;
    let (doc, vault_docs) = (planned.doc, planned.vault_docs.clone());
    let written = fill_new_doc(ctx, removing, planned).await;
    if written.is_err() {
        drop_all(ctx, doc, &vault_docs).await;
    }
    written
}

/// Writes the planned removal's new document, then this device's own word
/// into it.
async fn fill_new_doc<T: Transport>(
    ctx: &Ctx<T>,
    removing: Removing,
    planned: Planned,
) -> Result<NewDocWritten, RemoveDeviceError> {
    let Removing {
        old,
        old_config,
        me,
        request,
        ..
    } = removing;
    let Planned {
        doc: new_doc,
        plan,
        key: new_key,
        vault_docs,
    } = planned;
    let config = AccountConfig {
        identity: old_config.identity,
        recovery: old_config.recovery,
        fleet_key: Arc::new(new_key),
        doc: new_doc,
    };
    let last = ctx.write(&config, &plan.new_doc, None).await?;
    let known = known_writers(ctx, &old);
    let new = ctx
        .read_until(&config, &known, |read| read.view.epoch == Some(plan.epoch))
        .await?;
    // What it holds of the vaults it keeps it seals itself again by taking
    // part once the move is named, as a device that follows does.
    let carried = carry_over(&old.view, &new.view, &me, None, &[], |ticket| {
        ctx.write_document(ticket)
    })
    .map_err(RemovalRefused::Seal)?;
    let last = ctx.write(&config, &carried.records, last).await?;
    Ok(NewDocWritten {
        removed: request.removed,
        old_doc: plan.old_doc,
        moved: Moved {
            moved: FleetMove {
                doc: new_doc,
                fleet_key: config.fleet_key,
                epoch: plan.epoch,
                new_identity: None,
            },
            last_sequence: last,
        },
        vault_docs,
    })
}

/// Follows a successor this device opened in `old`, read as `old_config`
/// names the account: joins the new document, reads it until it is at the
/// successor's epoch with this device current there, and writes this
/// device's own word into it (`me`, its enrolment).
pub(crate) async fn follow<T: Transport>(
    ctx: &Ctx<T>,
    old: &FleetRead,
    old_config: &AccountConfig,
    followed: FollowedSuccessor,
    me: &DeviceEnrolment,
) -> Result<Followed, VerbError> {
    let FollowedSuccessor {
        epoch,
        doc_id,
        key,
        ticket,
        new_identity,
    } = followed;
    let ticket = String::from_utf8(ticket.to_vec())
        .map_err(|_| VerbError::Transport(TransportError::InvalidTicket))?;
    let doc = within(
        ctx.tunables.transport_call_timeout,
        ctx.transport.join_doc(ticket),
    )
    .await?;
    if doc.0 != doc_id {
        return Err(VerbError::Transport(TransportError::InvalidTicket));
    }
    let config = AccountConfig {
        identity: new_identity.unwrap_or(old_config.identity),
        recovery: old_config.recovery,
        fleet_key: Arc::new(key),
        doc,
    };
    let me_id = me.device_id();
    let known = known_writers(ctx, old);
    let new = ctx
        .read_until(&config, &known, |read| {
            read.view.epoch == Some(epoch)
                && read
                    .view
                    .devices
                    .iter()
                    .any(|device| device.enrolment.device_id() == me_id)
        })
        .await?;
    // Of this device's word, only what is newer than its own copy here is
    // carried (see `carry_over`), so following again never buries what it
    // has said here since. Its writes here go above what it has written
    // here already. Without the vault key nothing is sealed, so nothing can
    // fail to be.
    let floor = new.last_sequences.get(&me_id).copied();
    let carried = carry_over(&old.view, &new.view, me, None, &[], |ticket| {
        ctx.write_document(ticket)
    })
    .map_err(|_| VerbError::Unsealable)?;
    let last = ctx.write(&config, &carried.records, floor).await?;
    // Under a new identity key the new document's tombstones don't count in
    // the old one, which the old key anchors.
    let tombstones = if new_identity.is_some() {
        Vec::new()
    } else {
        new.view
            .account_records
            .iter()
            .filter(|record| {
                matches!(record, AccountRecord::Tombstone(tombstone)
                    if !old.view.is_removed(&tombstone.device_id()))
            })
            .cloned()
            .collect()
    };
    Ok(Followed {
        moved: Moved {
            moved: FleetMove {
                doc,
                fleet_key: config.fleet_key,
                epoch,
                new_identity,
            },
            last_sequence: last,
        },
        tombstones,
    })
}

/// A transport call, bounded.
async fn within<R>(
    timeout: std::time::Duration,
    call: impl Future<Output = Result<R, TransportError>>,
) -> Result<R, VerbError> {
    tokio::time::timeout(timeout, call)
        .await
        .unwrap_or(Err(TransportError::Failed))
        .map_err(VerbError::Transport)
}
