//! The account's vault index across the FFI ([`keys_sync::index`]).
//!
//! **Indexing** ([`SyncService::index_vault`]) is a user-present act on one
//! device, for a vault this device syncs: the account signs the vault's
//! first epoch on its document, and this device seals itself the vault's
//! secrets, its password with them, and says what it holds. It does so only for a vault the list
//! names by its id in the account: for one it names by none it writes
//! nothing and gives the id (the index's for the vault's document where it
//! has one, else one this device hands out) to keep beside the vault and name in the list ([`crate::SyncVaultWanted::fleet_vault_id`])
//! before indexing again. From
//! then on the vault is the account's: removing this device re-keys it, and
//! a device letting it go says so ([`SyncService::release_and_remove`]).
//!
//! **Taking part** ([`SyncService::take_part`]) is every holder's half,
//! once the app is unlocked (at each unlock, and after naming a move): for
//! each vault it syncs, by its id in the account, that the account indexes,
//! this device seals itself its secrets there and says what it holds, so a
//! removal of it re-keys the vault. The key the vault's password is sealed
//! under is one a member gives it, by switching the vault on: a device that
//! already synced the vault when another indexed it says only that it holds
//! it until then ([`SyncTakenPart::not_switched_on`]). A vault the account indexes that the
//! list names by no id yet takes no part: it comes back with its id, to
//! keep and name as above before taking part again. It returns the rest by
//! why: those whose keyfile or ticket it couldn't
//! have now, to ask again for, and those whose key factors the key store
//! can't give or whose keyfile isn't the one sealed for them, for the user
//! to see to. It seals to no other device.
//!
//! **A removal re-keys a vault only for a device that has taken part.** A
//! device that syncs an indexed vault but hasn't had it open since it was
//! indexed (or runs a client that doesn't take part) is tied to it by
//! nothing in the fleet, so removing it neither re-keys the vault nor
//! refuses for it, though it still holds the document's ticket and the
//! keyfile. Before a removal, a client offers to re-key every indexed vault
//! this device holds that the removed device may have synced, not only
//! those `vaults_to_rekey` names. If `take_part` neither returns nor lists
//! a vault the client keeps an id for, either something changed while it
//! ran (a switch-off of the vault here was under way, or the vault was
//! moved, written off or named by another id meanwhile: a client asks
//! again once it has taken up a move, or once a switch-off fails), or the
//! account no longer indexes it. Its status says so: a vault the
//! account no longer indexes reports [`crate::SyncPublishStatus::NotIndexed`]
//! (a move wrote it off, or carried over a read from before it was
//! indexed), and indexing it again under that id is refused
//! ([`SyncIndexRefused::NotHandedOut`]), since a removed device may still
//! read its document: once the user confirms, re-add it as a new vault.
//! Indexing again keeps the id the list names where the account still
//! indexes it, and is refused where the vault isn't the index's to write.
//!
//! A vault is indexed only with a keyfile: its secrets carry the keyfile's
//! key, which is what a device the vault is switched on for opens it with.
//! Both verbs take the keyfile from [`crate::SyncVaultKeys`], the factors
//! the vault opens with, so what is sealed is what opens it; a vault that
//! opens without a keyfile is refused [`SyncVerbError::KeyfileRequired`]
//! by indexing and listed `keyfile_changed` by taking part. The core never makes a
//! keyfile: adding one to a vault is the client's, a user-present re-key.

// uniffi exports take owned arguments.
#![allow(clippy::needless_pass_by_value)]

use std::sync::Arc;

use keys_account::fleet::{IndexRefused, SealSecretsError};
use keys_sync as ks;

use crate::account::DeviceVaultKey;
use crate::pairing::PairingAccountKeys;
use crate::sync_service::{SyncService, SyncVerbError, vault_id};

/// Why a vault can't be indexed as asked; nothing was written.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SyncIndexRefused {
    /// The account keys given aren't the ones that enrolled this device.
    NotTheAccount,
    /// This device isn't a current device of the account.
    NotCurrent,
    /// The vault document's ticket isn't its write ticket.
    TicketNotForDocument,
    /// The account indexes the vault's document as another vault, and
    /// doesn't index the id the vault is named by at all: only a vault named
    /// by the id this device handed out is told this (another device
    /// indexed the document first). Take part
    /// ([`SyncService::take_part`]): it gives the index's id to name. Never
    /// rename a vault to an id from anywhere else, and never one whose
    /// status is [`crate::SyncPublishStatus::NotIndexed`]: it left the
    /// account, and renaming it to an id the index holds would publish it
    /// again where a removed device may read.
    DocIndexedAsAnother { fleet_vault_id: Vec<u8> },
    /// The account indexes the vault on another document: a re-key moved it
    /// on, or the id named is another vault's.
    IndexedElsewhere,
    /// A re-key moved the vault with this id off the vault's document: the
    /// document is abandoned, not a new vault. Given only for a vault the
    /// list names by no id, or by the id this device handed out for it
    /// ([`SyncIndexOutcome::ToName`]): name the vault by this id and take its
    /// re-key up, or pair it again. A vault named by any other id is never
    /// told to rename.
    DocMovedOff { fleet_vault_id: Vec<u8> },
    /// A keyfile key sealed to this device for the vault at its current
    /// epoch differs from the one the vault opens with here: its keyfile
    /// changed without a re-key, this device hasn't taken up the keyfile a
    /// re-key sealed it, or a seal is wrong.
    KeyfileDiffers,
    /// The account indexes the most vaults it may (50), and this one isn't
    /// indexed: nothing was written. The vault goes on as it is here,
    /// unsynced; stop syncing it (`remove`) so its new document goes.
    AccountFull,
    /// The password the vault opens with here isn't the account's current
    /// one for it.
    PasswordDiffers,
    /// The vault's password is longer than the account can send its devices
    /// ([`crate::max_vault_password_bytes`]).
    PasswordTooLong,
    /// The list names the vault by an id the account doesn't index, and
    /// this device didn't hand it out for the vault on its document
    /// ([`SyncIndexOutcome::ToName`]): the vault left the account (a move
    /// wrote it off, or the index dropped it), or the id isn't this
    /// account's. Indexing it there would send every device still syncing
    /// it back to publishing on a document a removed device may read, so
    /// asking again is refused the same way. Its status is
    /// [`crate::SyncPublishStatus::NotIndexed`]: tell the user, and once
    /// they confirm, re-add it as a new vault (a new document and keyfile,
    /// indexed afresh) and stop syncing this one. Don't clear the id to
    /// index it again.
    NotHandedOut,
}

impl From<IndexRefused> for SyncVerbError {
    fn from(refused: IndexRefused) -> Self {
        use SyncIndexRefused as R;
        let reason = match refused {
            IndexRefused::NotTheAccount => R::NotTheAccount,
            IndexRefused::NotCurrent => R::NotCurrent,
            IndexRefused::TicketNotForDocument => R::TicketNotForDocument,
            IndexRefused::DocIndexedAsAnother(id) => R::DocIndexedAsAnother {
                fleet_vault_id: id.to_vec(),
            },
            IndexRefused::IndexedElsewhere => R::IndexedElsewhere,
            IndexRefused::DocMovedOff(id) => R::DocMovedOff {
                fleet_vault_id: id.to_vec(),
            },
            IndexRefused::KeyfileDiffers => R::KeyfileDiffers,
            IndexRefused::Full(_) => R::AccountFull,
            IndexRefused::PasswordDiffers => R::PasswordDiffers,
            IndexRefused::Seal(SealSecretsError::PasswordTooLong) => R::PasswordTooLong,
            // Sealing failed: no record was made.
            IndexRefused::Seal(_) => return Self::Unsealable,
        };
        Self::IndexRefused { reason }
    }
}

impl From<ks::IndexVaultError> for SyncVerbError {
    fn from(error: ks::IndexVaultError) -> Self {
        match error {
            ks::IndexVaultError::Refused(refused) => refused.into(),
            ks::IndexVaultError::Verb(verb) => verb.into(),
            ks::IndexVaultError::NotHandedOut => Self::IndexRefused {
                reason: SyncIndexRefused::NotHandedOut,
            },
        }
    }
}

/// A vault the account indexes, by the client's id and its id in the
/// account.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SyncIndexedVault {
    pub vault_id: String,
    pub fleet_vault_id: Vec<u8>,
}

/// What indexing a vault did ([`SyncService::index_vault`]).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SyncIndexOutcome {
    /// The vault is indexed by this id, the one the list names it by.
    Indexed { fleet_vault_id: Vec<u8> },
    /// The list names the vault by no id: nothing was written. Keep this id
    /// beside the vault, name it in the list
    /// ([`crate::SyncVaultWanted::fleet_vault_id`]), then call
    /// [`SyncService::index_vault`] again, which writes under it. Only a
    /// vault the list names by its id is indexed, as only that one stops
    /// publishing to a document a re-key moves it off. A new id is
    /// remembered (in the core's state file, for the vault on its document)
    /// as the one it may be indexed under, and until a read shows it
    /// indexed the vault publishes as it did unnamed, though it holds its
    /// edits while the account is unread or moving. The id is given before
    /// the vault's keyfile is asked for or the index planned, so the next
    /// call can still be refused ([`SyncVerbError::KeyfileRequired`], say):
    /// keep the name and ask again once that's seen to, or drop it. Asking
    /// with no name again gives the same id. Drop it too if the vault's
    /// document changes before it is indexed (it is paired again): the id
    /// was handed out for the document before. Refused
    /// `DocIndexedAsAnother` (another device indexed the document first),
    /// take part: it gives the index's id to name instead. A vault named by an id the
    /// account doesn't index and this device didn't hand out is a vault
    /// that left the account ([`SyncIndexRefused::NotHandedOut`]): its name
    /// is never dropped.
    ToName { fleet_vault_id: Vec<u8> },
}

/// What taking part did ([`SyncService::take_part`]).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SyncTakenPart {
    /// Each vault the account indexes that this device took its part in
    /// (or had already), by the id the list names it by.
    pub indexed: Vec<SyncIndexedVault>,
    /// Each vault (by the client's id) the account indexes whose keyfile
    /// or document ticket this device couldn't have now: nothing was
    /// written for it; ask again.
    pub later: Vec<String>,
    /// Each vault (by the client's id) the account indexes that the key
    /// store has no key for, or whose keyfile it can't read
    /// ([`SyncVerbError::KeyFactorsUnusable`]): nothing was written for it,
    /// and asking again won't help until the user sees to it.
    pub unusable: Vec<String>,
    /// Each vault (by the client's id) the account indexes whose keyfile
    /// here isn't the one sealed for it in the account: it opens without
    /// one, or a key sealed to this device there differs
    /// ([`SyncIndexRefused::KeyfileDiffers`]). Nothing was written for it,
    /// and indexing it again is refused the same way: the user's to see to.
    pub keyfile_changed: Vec<String>,
    /// Each of [`Self::indexed`] (by the client's id) whose password here
    /// isn't the account's current one. This device wrote its part but the
    /// password, and publishes nothing to the vault; indexing the vault again,
    /// or switching it on for another device, is refused. Settle it
    /// first ([`SyncService::current_password`]).
    pub password_differs: Vec<String>,
    /// Each vault (by the client's id) the account indexes and this device
    /// holds, but no member has sealed it the key the vault's password is
    /// sealed under. It wrote that it holds the vault, so removing this
    /// device re-keys it, but is no member until another device switches the
    /// vault on for it ([`SyncService::switch_on`]): say so. Where no member
    /// is left to, re-keying the vault here
    /// ([`SyncService::rekey_vault`]) makes this device one.
    pub not_switched_on: Vec<String>,
    /// Each vault the account indexes on the document the list syncs it on
    /// that the list names by no id in the account, or by the id this device
    /// handed out for it (`SyncIndexOutcome::ToName`) where another device
    /// indexed the document first, with the index's id. Nothing was written
    /// for it: name it by that id in the list
    /// ([`crate::SyncVaultWanted::fleet_vault_id`]), then call
    /// [`SyncService::take_part`] again. Only a vault the list names by
    /// its id takes part, as only that one stops publishing to a document
    /// a re-key moves it off.
    pub to_name: Vec<SyncIndexedVault>,
}

#[uniffi::export(async_runtime = "tokio")]
impl SyncService {
    /// Puts the vault `vault_id`, which the list syncs on a document, into
    /// the account's vault index, with the key of the keyfile it opens with
    /// sealed to this device. A user-present act: `account`
    /// and `my_key` are the account's keys and this device's vault key.
    /// It writes under the id in the account the list names the vault by
    /// ([`SyncIndexOutcome::Indexed`]). Where the list names none, nothing
    /// is written: it returns the id to name
    /// ([`SyncIndexOutcome::ToName`]), the index's for the vault's document
    /// if it has one, else a new one. Keep it beside the vault, name it in
    /// the list, and call this again.
    ///
    /// Where another device already indexed the vault, this one takes its part
    /// in it and no more: it may not be a member yet
    /// ([`SyncTakenPart::not_switched_on`], which [`Self::take_part`] says).
    ///
    /// On an error, or the app stopping part-way, ask again: indexing again
    /// finishes what was written. Until it does, what was written can name a
    /// vault the account doesn't index, and removing a device is refused for
    /// that ([`crate::SyncRemovalRefused`]) unless the vault is written off.
    ///
    /// # Errors
    /// [`SyncVerbError::IndexRefused`] with the reason (nothing written);
    /// [`SyncVerbError::KeyfileRequired`] for a vault that opens without a
    /// keyfile; [`SyncVerbError::KeyUnavailable`] if the key store can't
    /// give its keyfile now (ask again);
    /// [`SyncVerbError::KeyFactorsUnusable`] if it has no key for the vault
    /// or can't read its keyfile; [`SyncVerbError::NoDoc`]
    /// unless the list syncs the vault on a document the core holds it on;
    /// [`SyncVerbError::FleetUnread`] before a complete read holding this
    /// device's latest fleet write (ask again);
    /// [`SyncVerbError::MoveInFlight`], [`SyncVerbError::NoAccount`],
    /// [`SyncVerbError::NotEnrolled`], [`SyncVerbError::Superseded`] (the
    /// vault moved meanwhile), [`SyncVerbError::NodeUnavailable`],
    /// [`SyncVerbError::Unsealable`], or a write's.
    pub async fn index_vault(
        &self,
        vault_id: String,
        account: Arc<PairingAccountKeys>,
        my_key: Arc<DeviceVaultKey>,
    ) -> Result<SyncIndexOutcome, SyncVerbError> {
        let request = ks::IndexVault {
            vault: self::vault_id(vault_id)?,
            account: Arc::clone(&account.inner),
            vault_key: my_key.shared(),
        };
        Ok(match self.inner.index_vault(request).await? {
            ks::IndexOutcome::Indexed(id) => SyncIndexOutcome::Indexed {
                fleet_vault_id: id.to_vec(),
            },
            ks::IndexOutcome::ToName(id) => SyncIndexOutcome::ToName {
                fleet_vault_id: id.to_vec(),
            },
        })
    }

    /// This device takes its part in each vault the list syncs that the
    /// account indexes on the document the list syncs it on: it seals
    /// itself the vault's secrets there (with the key of the keyfile the
    /// vault opens with), unless it already has, and writes its holding
    /// (what its holding there already claims, with what it has now
    /// added), unless that says the same already; and where the latest
    /// switch intent for this device is its own switch-off, its switch-on of
    /// itself. A switch-off another device wrote it leaves standing: when
    /// the user adds a vault back here, call `write_switch` for this device
    /// first. Each vault goes on its own. Call it once the app is unlocked: at each unlock, and after
    /// naming a move; in between, the core keeps the holding in step with
    /// the copies the vault file comes to hold, by itself. Only a vault the list names by its id in the account
    /// takes part; one it names by none comes back with that id
    /// ([`SyncTakenPart::to_name`]): name it, then call this again. Returns
    /// each vault that took part with its id ([`SyncTakenPart::indexed`]),
    /// and the rest by why ([`SyncTakenPart::later`]: ask again;
    /// [`SyncTakenPart::unusable`] and [`SyncTakenPart::keyfile_changed`]:
    /// the user's to see to; [`SyncTakenPart::password_differs`] and
    /// [`SyncTakenPart::not_switched_on`]). Left out of every list: a vault the account
    /// doesn't index there (or not by the id the list names), one this
    /// device is letting go, and one that moved meanwhile.
    ///
    /// # Errors
    /// [`SyncVerbError::FleetUnread`] (ask again);
    /// [`SyncVerbError::MoveInFlight`], [`SyncVerbError::NoAccount`],
    /// [`SyncVerbError::NotEnrolled`] (also if this device isn't a current
    /// device), [`SyncVerbError::NodeUnavailable`],
    /// [`SyncVerbError::Unsealable`] (sealing failed other than for one
    /// vault's ticket), or a write's.
    pub async fn take_part(
        &self,
        my_key: Arc<DeviceVaultKey>,
    ) -> Result<SyncTakenPart, SyncVerbError> {
        let taken = self
            .inner
            .take_part(ks::TakePart {
                vault_key: my_key.shared(),
            })
            .await?;
        Ok(SyncTakenPart {
            indexed: indexed_vaults(taken.indexed),
            later: client_ids(taken.later),
            unusable: client_ids(taken.unusable),
            keyfile_changed: client_ids(taken.keyfile_changed),
            password_differs: client_ids(taken.password_differs),
            not_switched_on: client_ids(taken.not_switched_on),
            to_name: indexed_vaults(taken.to_name),
        })
    }
}

/// `vaults` across the FFI.
fn indexed_vaults(vaults: Vec<ks::IndexedVault>) -> Vec<SyncIndexedVault> {
    vaults
        .into_iter()
        .map(|vault| SyncIndexedVault {
            vault_id: vault.vault.as_str().to_owned(),
            fleet_vault_id: vault.fleet_vault.to_vec(),
        })
        .collect()
}

/// The client's ids of `vaults`.
fn client_ids(vaults: Vec<ks::VaultId>) -> Vec<String> {
    vaults
        .into_iter()
        .map(|vault| vault.as_str().to_owned())
        .collect()
}
