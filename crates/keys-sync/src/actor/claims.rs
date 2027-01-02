//! Says again which copies of a vault this device has, once that changes.
//!
//! Another device lets its own copy go, or warns that it is the only one, by
//! the holding this device last wrote. [`crate::SyncService::take_part`]
//! writes that when the client asks; here the core writes it again by
//! itself, for a vault this device has taken part in, when the copies its
//! vault file holds are no longer those the account reads it has.
//!
//! - A new copy counts once the vault file holds the merge
//!   ([`crate::VaultSyncStatus::merged_copies`]). It is said
//!   [`crate::config::CLAIM_AFTER`] later, and no more than once in each
//!   [`crate::config::CLAIM_INTERVAL`] for a vault.
//! - A claim the vault file may no longer bear out, because the file was
//!   replaced, is taken back at once.
//!
//! What is said comes from the vault's document alone, never from another
//! device's holding, so two devices can't set each other off.

use std::sync::Arc;

use keys_account::fleet::{HoldingOwed, plan_holding_again};
use tokio::time::Instant;

use super::{Actor, Input, OwnWrites};
use crate::ids::VaultId;
use crate::transport::TransportBinder;

impl<B: TransportBinder> Actor<B> {
    /// Writes the holdings due by `now`, and notes when the others are.
    pub(super) fn reconcile_claims(&mut self, now: Instant) {
        let after = self.config.tunables.claim_after;
        let (Ok(transport), Some(owed)) = (self.fleet_writer(), self.claims_owed()) else {
            return;
        };
        let interval = self.config.tunables.claim_interval;
        for (vault, owed) in owed {
            let Some(slot) = self.slots.get_mut(&vault) else {
                continue;
            };
            let Some(owed) = owed else {
                slot.claim_due = None;
                continue;
            };
            let soonest = now + after;
            let paced = (slot.claimed_at).map_or(soonest, |last| soonest.max(last + interval));
            let due = *slot.claim_due.get_or_insert(paced);
            // Once one written since the file was replaced has landed, the
            // rest is news like any other.
            let at_once = owed.takes_back && !slot.claims_dropped;
            if at_once || due <= now {
                slot.claim_due = None;
                slot.claimed_at = Some(now);
                self.write_claim(Arc::clone(&transport), &vault, &owed);
            }
        }
    }

    /// Has the account read again a while after any write of this device's,
    /// unless it is before then: one that failed, or landed once the read
    /// under way had begun, brings no read by itself.
    pub(super) fn reread_own_writes(&mut self, now: Instant) {
        let after = self.config.tunables.claim_after;
        if let Some(account) = self.account.as_mut()
            && account.own_writes == OwnWrites::Unread
        {
            account.read_retry_at.get_or_insert(now + after);
        }
    }

    /// For each vault, the holding this device owes the account, if any.
    /// `None` while that can't be told: no read yet that missed nothing and
    /// lists this device's own writes (a release of the vault among them).
    fn claims_owed(&self) -> Option<Vec<(VaultId, Option<HoldingOwed>)>> {
        (self.account.as_ref()).filter(|account| account.own_writes == OwnWrites::Read)?;
        let read = self.complete_read()?;
        let me = self.enrolment_in(read)?.device_id();
        let owed = self.slots.keys().map(|vault| {
            let fleet_vault = self
                .synced_doc(vault)
                .and_then(|doc| self.named_fleet_vault_on(read, vault, doc));
            let owed = fleet_vault.and_then(|fleet_vault| {
                plan_holding_again(&read.view, &me, &fleet_vault, self.heads(vault))
            });
            (vault.clone(), owed)
        });
        Some(owed.collect())
    }

    fn write_claim(&mut self, transport: Arc<B::Transport>, vault: &VaultId, owed: &HoldingOwed) {
        let Ok(write) = self.seal_fleet(&owed.record) else {
            return;
        };
        let dropped = self
            .file_replaced(vault)
            .then(|| (vault.clone(), self.forgets(vault)));
        let me = self.me.clone();
        tokio::spawn(async move {
            // One that fails is still owed, and planned again from the next
            // read.
            if write.put(transport).await.is_ok()
                && let Some(dropped) = dropped
            {
                Self::send(&me, Input::ClaimsDropped(vec![dropped]));
            }
        });
    }
}
