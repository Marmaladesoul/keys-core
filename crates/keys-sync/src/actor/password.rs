//! The actor's part in changing a vault's password and saying what it is
//! ([`crate::password`]).

use std::sync::Arc;

use keys_account::DeviceEnrolment;
use keys_account::fleet::{
    FleetRead, PasswordRefused, VaultId as FleetVaultId, current_password, plan_password_change,
};

use super::indexing::{HeldToTake, held_now, put_all};
use super::{Actor, Input};
use crate::ids::{DocId, VaultId};
use crate::password::{PasswordAsked, PasswordError, PasswordOf};
use crate::service::VerbError;
use crate::status::PublishStatus;
use crate::transport::{Transport, TransportBinder};

/// Whether a vault was last found to open here with the password the account
/// has for it, and the document it synced on then. It is said of one opening
/// of the vault: something else may change the file's password between two.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct PasswordFound {
    doc: DocId,
    agrees: bool,
}

impl<B: TransportBinder> Actor<B> {
    /// Changes a vault's password, or says what it is; see
    /// [`crate::SyncService::change_password`] and
    /// [`crate::SyncService::current_password`]. First what the vault opens
    /// with, from the key provider, and its document's ticket, from the node.
    pub(super) fn password(&mut self, of: PasswordOf, asked: PasswordAsked) {
        let (transport, doc) = match self.kept_vault_asked(&of.vault) {
            Ok(kept) => kept,
            Err(e) => return asked.refuse(e.into()),
        };
        let me = self.me.clone();
        let keys = self.keyfile_keys();
        let timeout = self.config.tunables.transport_call_timeout;
        tokio::spawn(async move {
            match held_now(&keys, &*transport, timeout, of.vault.clone(), doc).await {
                Ok(Some(held)) => {
                    let held = Box::new(held);
                    Self::send(&me, Input::PasswordHeld { of, asked, held });
                }
                // Indexed, so its keyfile is the one sealed for it: one that
                // opens without one has changed.
                Ok(None) => asked.refuse(PasswordRefused::KeyfileDiffers.into()),
                Err(e) => asked.refuse(e.into()),
            }
        });
    }

    /// Answers it with what this device `held` the vault with.
    pub(super) fn password_held(
        &mut self,
        of: &PasswordOf,
        asked: PasswordAsked,
        held: &HeldToTake,
    ) {
        // A version it missed wins over what is written from it, as one of
        // two changes made at once does, so no device that is away is waited
        // for. This device's own word is never missing.
        let read = match self.read_with_own_writes() {
            Ok(read) => read,
            Err(e) => return asked.refuse(e.into()),
        };
        let (transport, me, fleet_vault) = match self.password_part(&of.vault, held, &read) {
            Ok(found) => found,
            Err(e) => return asked.refuse(e),
        };
        let (view, key) = (&read.view, &of.vault_key);
        let vault = held.as_held(fleet_vault);
        let access = |ticket: &[u8]| transport.write_access(ticket);
        match asked {
            PasswordAsked::Change(new, reply) => {
                let planned = plan_password_change(view, &me, key, &vault, &new, access)
                    .map_err(PasswordError::from)
                    .and_then(|records| Ok(self.seal_all(&records)?));
                let writes = match planned {
                    Ok(writes) => writes,
                    Err(e) => return drop(reply.send(Err(e))),
                };
                // Until taking part finds the file has changed too, and the
                // write landed.
                self.password_found(&of.vault, false);
                tokio::spawn(async move {
                    let written = put_all(&transport, writes).await;
                    let _ = reply.send(written.map_err(PasswordError::from));
                });
            }
            PasswordAsked::Current(reply) => {
                let current = current_password(view, &me, key, &vault, access);
                match &current {
                    Ok(current) => self.password_found(&of.vault, current.password.is_none()),
                    // As in taking part: there is none to differ from yet.
                    Err(PasswordRefused::NotSwitchedOn | PasswordRefused::PasswordUnread) => {
                        self.password_found(&of.vault, true);
                    }
                    Err(_) => {}
                }
                let _ = reply.send(current.map_err(PasswordError::from));
            }
        }
    }

    /// The node, and in `read` this device and `vault`, on the document this
    /// device `held` it on.
    fn password_part(
        &mut self,
        vault: &VaultId,
        held: &HeldToTake,
        read: &FleetRead,
    ) -> Result<(Arc<B::Transport>, DeviceEnrolment, FleetVaultId), PasswordError> {
        let (transport, now_on) = self.kept_vault_asked(vault)?;
        // The vault moved meanwhile.
        if now_on != held.doc {
            return Err(VerbError::Superseded.into());
        }
        let me = self.enrolment_in(read).ok_or(PasswordRefused::NotCurrent)?;
        let fleet_vault = self
            .named_fleet_vault_on(read, vault, held.doc)
            .ok_or(PasswordRefused::NotIndexedHere)?;
        Ok((transport, me, fleet_vault))
    }

    /// Notes whether `vault` was found to open here with the password the
    /// account has for it. If it does, the copies that wouldn't open before
    /// that was known are tried again.
    pub(super) fn password_found(&mut self, vault: &VaultId, agrees: bool) {
        let found = (self.synced_doc(vault)).map(|doc| PasswordFound { doc, agrees });
        let slot = self.slot(vault);
        if slot.password == found {
            return;
        }
        if agrees {
            slot.memo.unlocked();
            slot.resets.unlocks += 1;
        }
        slot.password = found;
        slot.dirty = true;
    }

    /// Whether `vault`, which the account indexes on `doc`, was found to open
    /// here with the account's password; `None` if nothing has said yet.
    pub(super) fn password_agrees(&self, vault: &VaultId, doc: DocId) -> Option<bool> {
        let found = self.slots.get(vault)?.password?;
        (found.doc == doc).then_some(found.agrees)
    }

    /// Whether what `vault` opens with now is known to be the account's
    /// password. Of a vault that is shut, what was found says only what the
    /// copy still owed opens with.
    pub(super) fn password_is_current(&self, vault: &VaultId, doc: DocId) -> bool {
        self.engines.contains_key(vault) && self.password_agrees(vault, doc) == Some(true)
    }

    /// What a round reports instead of publishing `vault`, which the account
    /// indexes on `doc`, if its password here stops it.
    pub(super) fn password_holds(&self, vault: &VaultId, doc: DocId) -> Option<PublishStatus> {
        match self.password_agrees(vault, doc) {
            Some(true) => None,
            Some(false) => Some(PublishStatus::PasswordDiffers),
            None => Some(PublishStatus::WaitingForUnlock),
        }
    }
}
