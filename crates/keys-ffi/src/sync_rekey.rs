//! Re-keying one vault, and taking a re-key up, across the FFI
//! ([`keys_sync::rekey`]).
//!
//! **Re-keying one vault** ([`SyncService::rekey_vault`]) moves it to a new
//! document under a new keyfile for the devices the user chooses, with no
//! device removed from the account: a device left out keeps the copy it has
//! and gets nothing newer. The password stays as it is, and goes to the
//! members sealed under a key the re-key makes.
//!
//! **Taking a re-key up.** When the account moves a vault this device syncs
//! to a new document under a new keyfile (this, or a removal that re-keys
//! it, to leave the removed device out), the vault's status says [`crate::SyncPublishStatus::MovedOn`]:
//! nothing more is published to the old document. (Until the account is
//! first read at each launch, and while it moves to a new fleet document,
//! a vault the list names an id for says
//! [`crate::SyncPublishStatus::AwaitingFleetRead`] and publishes nothing.)
//! Each member, the device that re-keyed included, then takes it up:
//!
//! 1. [`SyncService::rekeyed_factors`] gives the new keyfile (a `KeePass`
//!    `.keyx`) and the vault's password, as sealed to this device. Store
//!    them beside the old ones first, then change this device's copy of the
//!    vault to both (keeping its password where none is given), and only
//!    then make them the vault's, so [`crate::SyncVaultKeys`] gives them.
//!    Keep the old keyfile and password aside until step 2 returns. A crash
//!    part-way leaves a vault that opens with one of the two pairs kept; if
//!    neither opens it, ask [`SyncService::rekeyed_factors`] again while
//!    the status still says moved on: it gives the same ones back.
//! 2. [`SyncService::take_up_rekey`] joins the new document (the ticket
//!    never leaves the core) once the key store gives those, and
//!    switches the vault to it. Record the document it returns in the list,
//!    as for [`SyncService::join`], then let the old keyfile and password go.
//! 3. [`SyncService::take_part`] says this device holds the vault at the new
//!    epoch.
//!
//! **The keyfile kept aside.** Both steps take `previous_keyfile`: the
//! keyfile (its file contents) this device's copy opened with on the
//! document it still syncs on. The move is proven from that one each time,
//! so give it from the moment the key store gives the new one, and
//! `None` until then. If another re-key overtakes this one part-way, the one
//! to keep is still the one the document this device syncs on opened with,
//! not the one the first re-key brought. Keep it with that document's id and
//! give it only while the vault is still on that document: the app can be
//! killed after the new document is recorded and before this is deleted, and
//! given at the next re-key it would have an honest move refused
//! ([`SyncRekeyRefused::MoveUnproven`]).
//!
//! A device nothing is sealed to at the new epoch is refused
//! [`SyncRekeyRefused::NotSealedHere`], and its vault stays moved on,
//! publishing nothing: ask again once the account changes (a later fleet
//! document may not have the seal carried into it yet), and if the re-key
//! left this device out, the user stops syncing the vault there.
//!
//! **A re-key the account can't prove to this device** is refused
//! [`SyncRekeyRefused::MoveUnproven`]. It happens to honest devices, and it
//! doesn't pass: the vault stays moved on, and gets nothing newer. Tell the
//! user, who can bring the vault back on their own word:
//!
//! 1. [`SyncService::rekey_offer`] says which move it is, and which other
//!    devices gave this one the new keyfile. Refused
//!    [`SyncRekeyRefused::NotSealedHere`], there is nobody to ask about, so
//!    don't.
//! 2. Ask about one of those devices, by the name the account gives its id,
//!    with a field for its code: "Old laptop gave this Mac a new key for
//!    this vault. Is that device yours, and with you?" Say that a yes gives
//!    that device, and any other already using the new key, this vault's
//!    newer entries, if it has the vault's password. Never say that a
//!    device without the password gets nothing: one that once had the vault
//!    can be sent the new copy still locked, to guess at. Say where the
//!    code is: on that device's own screen, where
//!    [`crate::DeviceSyncKeys::device_code`] gives it. Make Cancel the
//!    default. Say what to do if the device isn't to hand: give this one
//!    the vault again from a device that is up to date.
//! 3. [`SyncService::vouched_rekey_factors`] in place of step 1 above and
//!    [`SyncService::take_up_vouched_rekey`] in place of step 2, both with
//!    the same [`SyncRekeyVouch`], the rest as above but for two things.
//!    A password other than the one the copy opens with here isn't taken on
//!    that device's word: refused [`SyncRekeyRefused::PasswordNeeded`], ask
//!    the user for "the password you chose on that device", never showing or
//!    hinting at it, and ask again with it as `typed_password`.
//!    And keep the old keyfile and password until a copy from another device has merged, and
//!    if the user gives up before then, put it back. Put it back too if
//!    the second is refused [`SyncRekeyRefused::NotMovedOn`] once the copy
//!    has changed: the account has the vault on its old document again,
//!    whose copies open with the old ones. Either way, should the
//!    account have the vault on its old document again, it publishes there
//!    only once the [`SyncService`] has been started again: so start it
//!    again after putting them back, or when the user gives up with
//!    the copy not yet changed. Until a copy has merged, create or join no
//!    other document for the vault, don't take it out of sync and put the
//!    same copy back, and list it only on the document the second answers with.
//!    This device's copy, edits and all, is merged with the others'.
//!    The keyfile to keep is the one the last merged copy opened with: asked
//!    a second time before any has merged, go on keeping that one, not the
//!    one the first answer brought. If the [`SyncService`] is started
//!    again before the vault's copy was changed, by a relaunch or within
//!    the same process, drop the keyfile handed over and ask afresh: never
//!    change the copy to one an earlier service gave.
//!
//! Once it has joined, until a copy merges, the vault's status is
//! [`crate::SyncPublishStatus::AwaitingSwitchOnCopy`]: another device on the
//! new document has to be online, so say so. If none ever is, giving this
//! device the vault again is the way back.
//!
//! Refused [`SyncRekeyRefused::OfferChanged`], the account has moved on
//! since: start again from the offer, and ask again. Never keep an answer
//! for later. Refused [`SyncRekeyRefused::CodeDiffers`], say only that it
//! isn't that device's code.
//!
//! **Never show a code but this device's own**, on the screen that asks for
//! one least of all, nor write one to a log. The name asked about may be
//! wrong, since any device of the account can rename any other; the code is
//! what tells, so say to read it off the device itself. What it shows is
//! that the device is to hand, not that nobody else controls it.

// uniffi exports take owned arguments.
#![allow(clippy::needless_pass_by_value)]

use std::sync::Arc;

use keys_account::DeviceCode;
use keys_account::fleet::{EpochChecks, SealSecretsError, VaultRekeyRefused};
use keys_sync as ks;
use zeroize::Zeroizing;

use crate::account::DeviceVaultKey;
use crate::backup::BackupKey;
use crate::pairing::PairingAccountKeys;
use crate::sync_service::{SyncSealedFactors, SyncService, SyncVerbError, doc_id, vault_id};
use crate::sync_succession::{device_ids, fleet_device_id, synced_keyfile_key};

/// Why a vault can't be re-keyed as asked ([`SyncService::rekey_vault`]);
/// nothing was written.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SyncRekeyVaultRefused {
    /// The account keys given aren't the ones that enrolled this device.
    NotTheAccount,
    /// This device isn't a current device of the account.
    NotCurrent,
    /// The account doesn't index the vault, by the id the list names it by,
    /// on the document this device syncs it on: index it, or take its
    /// re-key up, first. Asked again after a failure, it means the vault was
    /// re-keyed after all.
    NotIndexedHere,
    /// The account indexes the vault being put back
    /// ([`SyncService::put_back_vault`]): another device put it back first,
    /// or this one did after all. Take its re-key up.
    AlreadyIndexed,
    /// Putting a vault back: the backup key doesn't show that the recovery
    /// code signed the last replacement of the account's keys
    /// ([`crate::BackupKey::replaced_by_code`]).
    NotReplacedByCode,
    /// Putting a vault back: the account has the most vaults it may
    /// ([`SyncService::room_for_vault`]).
    AccountFull,
    /// The keyfile the vault opens with here isn't the one the account
    /// committed to for it, or it opens without one.
    KeyfileDiffers,
    /// The password the vault opens with here isn't the account's current
    /// one for it.
    PasswordDiffers,
    /// The vault's password is longer than the account can send its devices
    /// ([`crate::max_vault_password_bytes`]).
    PasswordTooLong,
    /// This device isn't among the members chosen.
    LeavesItselfOut,
    /// A member chosen (`device_id`) isn't a current device of the account.
    MemberNotCurrent { device_id: Vec<u8> },
    /// The vault's epoch is already the highest there is, which only a
    /// holder of the account identity key can bring about: write the vault
    /// off and index it again.
    EpochExhausted,
}

fn rekey_request(
    vault_id: String,
    account: &PairingAccountKeys,
    members: &[Vec<u8>],
    my_key: &DeviceVaultKey,
    place: ks::RekeyedVaultIs,
) -> Result<ks::RekeyVault, SyncVerbError> {
    Ok(ks::RekeyVault {
        vault: self::vault_id(vault_id)?,
        account: Arc::clone(&account.inner),
        vault_key: my_key.shared(),
        members: device_ids(members)?,
        vault_is: place,
    })
}

impl From<ks::RekeyVaultError> for SyncVerbError {
    fn from(error: ks::RekeyVaultError) -> Self {
        use SyncRekeyVaultRefused as R;
        use VaultRekeyRefused as V;
        let refused = match error {
            ks::RekeyVaultError::Verb(error) => return error.into(),
            ks::RekeyVaultError::Refused(refused) => refused,
        };
        let reason = match refused {
            V::NotTheAccount => R::NotTheAccount,
            V::NotCurrent => R::NotCurrent,
            V::NotIndexedHere => R::NotIndexedHere,
            V::AlreadyIndexed => R::AlreadyIndexed,
            V::NotReplacedByCode => R::NotReplacedByCode,
            V::Full(_) => R::AccountFull,
            V::KeyfileDiffers => R::KeyfileDiffers,
            V::PasswordDiffers => R::PasswordDiffers,
            V::Seal(SealSecretsError::PasswordTooLong) => R::PasswordTooLong,
            V::LeavesItselfOut => R::LeavesItselfOut,
            V::MemberNotCurrent(device_id) => R::MemberNotCurrent {
                device_id: device_id.as_bytes().to_vec(),
            },
            V::EpochExhausted => R::EpochExhausted,
            // The service makes the document, its ticket and the keyfile key,
            // so any of these is a seal that can't be made.
            V::NotANewDocument | V::SameKeyfile | V::Seal(_) => return Self::Unsealable,
        };
        Self::RekeyVaultRefused { reason }
    }
}

/// Why a re-key can't be taken up.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SyncRekeyRefused {
    /// The account doesn't index the vault, by the id the list names it by,
    /// on a document other than the one the list syncs it on: there's no
    /// re-key to take up (or it has been taken up).
    NotMovedOn,
    /// Nothing sealed to this device at the vault's new epoch opens here:
    /// the re-key left it out, or the account has moved to a later fleet
    /// document its sealer hasn't carried the seal into yet (ask again once
    /// the account has changed).
    NotSealedHere,
    /// The account's move of the vault isn't proven from the document this
    /// device syncs it on, under the keyfile key the vault opens with here,
    /// as the device that re-keys always proves it: the re-key isn't taken,
    /// and the vault stays moved on. A device that missed a few re-keys
    /// takes the latest up all the same; one that missed more than the
    /// account keeps proofs of, or one before a removal re-keyed the vault,
    /// or that took up the other of two re-keys made at once, is refused
    /// this way too. The user can vouch for the move
    /// ([`SyncService::vouched_rekey_factors`]).
    MoveUnproven,
    /// The user vouched for another move than the account's latest, or for a
    /// device whose secrets for it no longer open here: ask again, from
    /// [`SyncService::rekey_offer`].
    OfferChanged,
    /// What the user typed isn't the code of the device they vouched for.
    /// Say so, and nothing about the code expected.
    CodeDiffers,
    /// The move the user vouched for brings a password other than the one
    /// this device's copy opens with: ask them for it, never showing or
    /// hinting at it, and ask again with what they type.
    PasswordNeeded,
    /// What the user typed isn't the password the move brings.
    PasswordWrong,
    /// The key store doesn't give the new keyfile for the vault yet: change
    /// the vault to the factors [`SyncService::rekeyed_factors`] gives, and
    /// store them, first.
    KeyfileNotRekeyed,
    /// As [`Self::KeyfileNotRekeyed`], of the vault's password.
    PasswordNotRekeyed,
}

impl From<ks::RekeyRefused> for SyncVerbError {
    fn from(refused: ks::RekeyRefused) -> Self {
        use SyncRekeyRefused as R;
        let reason = match refused {
            ks::RekeyRefused::NotMovedOn => R::NotMovedOn,
            ks::RekeyRefused::NotSealedHere => R::NotSealedHere,
            ks::RekeyRefused::MoveUnproven => R::MoveUnproven,
            ks::RekeyRefused::OfferChanged => R::OfferChanged,
            ks::RekeyRefused::CodeDiffers => R::CodeDiffers,
            ks::RekeyRefused::PasswordNeeded => R::PasswordNeeded,
            ks::RekeyRefused::PasswordWrong => R::PasswordWrong,
            ks::RekeyRefused::KeyfileNotRekeyed => R::KeyfileNotRekeyed,
            ks::RekeyRefused::PasswordNotRekeyed => R::PasswordNotRekeyed,
        };
        Self::RekeyRefused { reason }
    }
}

/// The move of a vault the user is asked about: hand it back as it came.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SyncOfferedMove {
    pub epoch: u64,
    pub doc_id: Vec<u8>,
    pub keyfile_commitment: Vec<u8>,
    pub holder_proof: Vec<u8>,
}

impl From<ks::OfferedMove> for SyncOfferedMove {
    fn from(moved: ks::OfferedMove) -> Self {
        Self {
            epoch: moved.epoch,
            doc_id: moved.doc.0.to_vec(),
            keyfile_commitment: moved.checks.keyfile_commitment.to_vec(),
            holder_proof: moved.checks.holder_proof.to_vec(),
        }
    }
}

impl SyncOfferedMove {
    /// The move as the core gave it. A check that isn't its length is no
    /// move the core offered.
    fn given(&self) -> Result<ks::OfferedMove, SyncVerbError> {
        let changed = |_| SyncVerbError::RekeyRefused {
            reason: SyncRekeyRefused::OfferChanged,
        };
        Ok(ks::OfferedMove {
            epoch: self.epoch,
            doc: doc_id(self.doc_id.clone())?,
            checks: EpochChecks {
                keyfile_commitment: self
                    .keyfile_commitment
                    .as_slice()
                    .try_into()
                    .map_err(changed)?,
                holder_proof: self.holder_proof.as_slice().try_into().map_err(changed)?,
            },
        })
    }
}

/// What the user can vouch for ([`SyncService::rekey_offer`]).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SyncRekeyOffer {
    pub moved: SyncOfferedMove,
    /// The other current devices that gave this one the new keyfile, by
    /// device id; at least one. The account's status names them.
    pub device_ids: Vec<Vec<u8>>,
}

/// The user's yes: `device_id`, one of the offer's for `moved`, is theirs and
/// with them. `code` is what they typed from its screen, as they typed it.
/// No `Debug` here, so the core logs none; a binding may still print a
/// record whole, so never log one.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct SyncRekeyVouch {
    pub moved: SyncOfferedMove,
    pub device_id: Vec<u8>,
    pub code: String,
}

impl SyncRekeyVouch {
    fn word(&self) -> Result<ks::MoveWord, SyncVerbError> {
        let code = DeviceCode::parse(&self.code).ok_or(SyncVerbError::RekeyRefused {
            reason: SyncRekeyRefused::CodeDiffers,
        })?;
        Ok(ks::MoveWord::User(ks::Vouch {
            moved: self.moved.given()?,
            device: fleet_device_id(&self.device_id)?,
            code,
        }))
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl SyncService {
    /// What the user can vouch for of the vault `vault_id`'s re-key, once
    /// [`Self::rekeyed_factors`] is refused
    /// [`SyncRekeyRefused::MoveUnproven`] (above). `my_key` is this device's
    /// vault key (the app is unlocked).
    ///
    /// Its devices also say where a password came from: where
    /// [`Self::rekeyed_factors`] gives another password than this copy opens
    /// with, one changed here since, ask this before
    /// [`Self::take_up_rekey`], and tell the user which device's password
    /// the vault now opens with, and that the one it had no longer does.
    ///
    /// # Errors
    /// [`SyncVerbError::RekeyRefused`] ([`SyncRekeyRefused::NotMovedOn`], or
    /// [`SyncRekeyRefused::NotSealedHere`] if no other current device gave
    /// this one the new keyfile), else as for [`Self::rekeyed_factors`].
    pub async fn rekey_offer(
        &self,
        vault_id: String,
        my_key: Arc<DeviceVaultKey>,
    ) -> Result<SyncRekeyOffer, SyncVerbError> {
        let offer = self
            .inner
            .rekey_offer(self::vault_id(vault_id)?, my_key.shared())
            .await?;
        Ok(SyncRekeyOffer {
            moved: offer.moved.into(),
            device_ids: offer
                .from
                .iter()
                .map(|device| device.as_bytes().to_vec())
                .collect(),
        })
    }

    /// Re-keys the vault `vault_id` on its own: moves it to a new document
    /// under a new keyfile, both made here, for `members`, the current
    /// devices the user chose by device id, this one among them. Name them as this
    /// client knows them from outside the fleet: the rule, "Whom to seal
    /// to", is in KNOWN-SECURITY-LIMITATIONS.md §5. `account` is the
    /// account's keys (a user-present act) and `my_key` this device's vault
    /// key. Every member, this device included, then takes the re-key up as
    /// below, once the vault's status says it moved on, and gets the new
    /// keyfile there; one that doesn't sync the vault yet finds it switched
    /// on for it.
    ///
    /// After a failure, or the app stopping part-way, ask again if the vault
    /// hasn't moved on, for the same members or others. Until then a member
    /// that hadn't taken the vault's last re-key up may be refused it
    /// ([`SyncRekeyRefused::NotSealedHere`]).
    ///
    /// The vault's password goes with it, as this device has it. It is refused
    /// where that isn't the account's current one, but a device no member has
    /// switched the vault on for ([`crate::SyncTakenPart::not_switched_on`])
    /// can't tell: every member's copy then takes this device's. So offer it
    /// there only when no member is left to switch the vault on for it.
    ///
    /// # Errors
    /// [`SyncVerbError::RekeyVaultRefused`] with the reason (nothing
    /// written); [`SyncVerbError::InvalidId`] for a member that isn't a device id;
    /// else as for [`Self::switch_on`].
    pub async fn rekey_vault(
        &self,
        vault_id: String,
        account: Arc<PairingAccountKeys>,
        members: Vec<Vec<u8>>,
        my_key: Arc<DeviceVaultKey>,
    ) -> Result<(), SyncVerbError> {
        let place = ks::RekeyedVaultIs::Indexed;
        let request = rekey_request(vault_id, &account, &members, &my_key, place)?;
        Ok(self.inner.rekey_vault(request).await?)
    }

    /// Puts the vault `vault_id` back into the account, for `members`: one this
    /// device still holds and the account doesn't index
    /// ([`crate::SyncPublishStatus::NotIndexed`]). It keeps the id the list
    /// names it by, and moves to a new document under a new keyfile, as
    /// [`Self::rekey_vault`] moves one the account indexes; everything said
    /// there holds here. This device and every member that held it on the same
    /// document then find it moved on and take it up as any re-key, and their
    /// changes merge. One that hadn't taken up an earlier re-key of the vault
    /// is still on the document before, and can't check this move
    /// ([`SyncRekeyRefused::MoveUnproven`]): it takes it up on the user's word,
    /// with the other device's code ([`Self::rekey_offer`]).
    ///
    /// `backup_key` is the account's, as this device keeps it. It must show
    /// that the recovery code signed the last replacement of the account's
    /// keys, or nothing is put back. Ask it first
    /// ([`crate::BackupKey::replaced_by_code`]), then the user, on one device:
    /// "Sync it again?". Where it says no, or this device has none, suggest
    /// running Lost or Stolen with the code instead. Nothing records a "no":
    /// the vault goes on saying it isn't indexed, so go on offering it there.
    ///
    /// Said yes to on two devices before either heard of the other, the
    /// account keeps one. The device that made the other is refused it
    /// ([`SyncRekeyRefused::MoveUnproven`]) with nothing lost, and takes it up
    /// on the user's word ([`Self::rekey_offer`]). One the other didn't
    /// choose as a member needs the vault switched on for it first
    /// ([`SyncRekeyRefused::NotSealedHere`]).
    ///
    /// # Errors
    /// As for [`Self::rekey_vault`], with
    /// [`SyncRekeyVaultRefused::AlreadyIndexed`] if the account indexes it,
    /// [`SyncRekeyVaultRefused::NotReplacedByCode`] and
    /// [`SyncRekeyVaultRefused::AccountFull`].
    pub async fn put_back_vault(
        &self,
        vault_id: String,
        account: Arc<PairingAccountKeys>,
        members: Vec<Vec<u8>>,
        my_key: Arc<DeviceVaultKey>,
        backup_key: Arc<BackupKey>,
    ) -> Result<(), SyncVerbError> {
        let place = ks::RekeyedVaultIs::LeftOut {
            backup_key: Box::new(backup_key.inner().clone()),
        };
        let request = rekey_request(vault_id, &account, &members, &my_key, place)?;
        Ok(self.inner.rekey_vault(request).await?)
    }

    /// The new keyfile a re-key of the vault `vault_id` sealed to this
    /// device, and the vault's password. `my_key` is this device's vault key
    /// (the app is unlocked), and `previous_keyfile` the keyfile kept aside,
    /// if one is yet (above).
    /// Change this device's copy of the vault to both (keeping its password
    /// where none is given), and store them as the vault's, then
    /// [`Self::take_up_rekey`]. Ask once the vault's status says
    /// [`crate::SyncPublishStatus::MovedOn`].
    ///
    /// # Errors
    /// [`SyncVerbError::RekeyRefused`] with the reason;
    /// [`SyncVerbError::KeyfileUnreadable`] for a `previous_keyfile` that
    /// can't be read as one;
    /// [`SyncVerbError::FleetUnread`] (ask again);
    /// [`SyncVerbError::MoveInFlight`], [`SyncVerbError::NoAccount`],
    /// [`SyncVerbError::NotEnrolled`] (also if this device isn't a current
    /// device), [`SyncVerbError::NodeUnavailable`];
    /// [`SyncVerbError::KeyUnavailable`] (ask again) or
    /// [`SyncVerbError::KeyFactorsUnusable`] from [`crate::SyncVaultKeys`]
    /// for what the vault opens with here: one the user has shut must be
    /// opened first.
    pub async fn rekeyed_factors(
        &self,
        vault_id: String,
        my_key: Arc<DeviceVaultKey>,
        previous_keyfile: Option<Vec<u8>>,
    ) -> Result<SyncSealedFactors, SyncVerbError> {
        let request = rekeyed(
            vault_id,
            &my_key,
            ks::MoveWord::Proof,
            previous_keyfile,
            None,
        )?;
        Ok(self.inner.rekeyed_factors(request).await?.into())
    }

    /// As [`Self::rekeyed_factors`], for a re-key refused
    /// [`SyncRekeyRefused::MoveUnproven`] that the user, asked just now,
    /// vouched for (above): the secrets are the ones that device sealed.
    /// Only the proof is let off. `typed_password` is what the user typed
    /// once asked for the vault's password there. A device the re-key left out is offered
    /// nothing ([`Self::rekey_offer`]) and refused
    /// [`SyncRekeyRefused::OfferChanged`] here; one removed from the account
    /// is refused [`SyncVerbError::NotEnrolled`].
    ///
    /// # Errors
    /// As for [`Self::rekeyed_factors`], but in place of
    /// [`SyncRekeyRefused::MoveUnproven`],
    /// [`SyncRekeyRefused::OfferChanged`],
    /// [`SyncRekeyRefused::CodeDiffers`],
    /// [`SyncRekeyRefused::PasswordNeeded`] and
    /// [`SyncRekeyRefused::PasswordWrong`]; [`SyncVerbError::InvalidId`] for
    /// an id in `vouch` that isn't one; [`SyncVerbError::PairingInFlight`]
    /// while a document is still being joined or created for the vault, by
    /// an earlier take-up say (ask again); [`SyncVerbError::StateUnwritable`]
    /// if it couldn't be written down that the vault waits for a copy.
    pub async fn vouched_rekey_factors(
        &self,
        vault_id: String,
        my_key: Arc<DeviceVaultKey>,
        vouch: SyncRekeyVouch,
        typed_password: Option<Vec<u8>>,
    ) -> Result<SyncSealedFactors, SyncVerbError> {
        let typed_password = typed_password.map(Zeroizing::new);
        let request = rekeyed(vault_id, &my_key, vouch.word()?, None, typed_password)?;
        Ok(self.inner.rekeyed_factors(request).await?.into())
    }

    /// Takes up a re-key of the vault `vault_id`: once the key store gives
    /// the factors [`Self::rekeyed_factors`] gives, joins the vault's new
    /// document with the ticket sealed to this device there and switches
    /// the vault to it, letting go of the old one. `previous_keyfile` is the
    /// keyfile kept aside, which the move is proven from again. Record the document it
    /// returns in the list, as for [`Self::join`], then
    /// [`Self::take_part`]. Asked again once the vault has switched, it is
    /// refused [`SyncRekeyRefused::NotMovedOn`].
    ///
    /// It is refused that too where the account has the vault on its old
    /// document again (a removal planned before the re-key can undo it).
    /// [`Self::doc_of`] tells the two apart. Where it gives the old document
    /// still, put the keyfile and password kept aside back, as the other
    /// copies open with those; let go of them only where it gives the new
    /// one.
    ///
    /// A join that fails ([`SyncVerbError::Transport`]) leaves the vault
    /// where it was. Start again from [`Self::rekeyed_factors`], not only
    /// when the vault's status changes: this device may have read of an
    /// older re-key, whose document the other members have left, and a newer
    /// one is the same [`crate::SyncPublishStatus::MovedOn`].
    ///
    /// # Errors
    /// [`SyncVerbError::RekeyRefused`] with the reason
    /// ([`SyncRekeyRefused::KeyfileNotRekeyed`] while the key store gives
    /// another keyfile or none, [`SyncRekeyRefused::PasswordNotRekeyed`]
    /// while it gives another password);
    /// [`SyncVerbError::KeyfileUnreadable`] as for
    /// [`Self::rekeyed_factors`]; [`SyncVerbError::KeyUnavailable`] (ask
    /// again); [`SyncVerbError::KeyFactorsUnusable`];
    /// [`SyncVerbError::FleetUnread`] (ask again);
    /// [`SyncVerbError::MoveInFlight`], [`SyncVerbError::NoAccount`],
    /// [`SyncVerbError::NotEnrolled`], [`SyncVerbError::NodeUnavailable`],
    /// [`SyncVerbError::PairingInFlight`], or a join's.
    pub async fn take_up_rekey(
        &self,
        vault_id: String,
        my_key: Arc<DeviceVaultKey>,
        previous_keyfile: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, SyncVerbError> {
        let request = rekeyed(
            vault_id,
            &my_key,
            ks::MoveWord::Proof,
            previous_keyfile,
            None,
        )?;
        self.join_rekeyed(request).await
    }

    /// As [`Self::take_up_rekey`], for a re-key the user vouched for, once
    /// the key store gives the factors [`Self::vouched_rekey_factors`]
    /// gives, with the same `vouch`. Nothing is published to the new document until another
    /// device's copy from it has merged
    /// ([`crate::SyncPublishStatus::AwaitingSwitchOnCopy`]).
    ///
    /// # Errors
    /// As for [`Self::take_up_rekey`], with those of
    /// [`Self::vouched_rekey_factors`].
    pub async fn take_up_vouched_rekey(
        &self,
        vault_id: String,
        my_key: Arc<DeviceVaultKey>,
        vouch: SyncRekeyVouch,
    ) -> Result<Vec<u8>, SyncVerbError> {
        let request = rekeyed(vault_id, &my_key, vouch.word()?, None, None)?;
        self.join_rekeyed(request).await
    }
}

impl SyncService {
    async fn join_rekeyed(&self, request: ks::RekeyedVault) -> Result<Vec<u8>, SyncVerbError> {
        Ok(self.inner.take_up_rekey(request).await?.0.to_vec())
    }
}

/// What taking up the vault's re-key on `word` asks of the service, with the
/// keyfile kept aside and what the user typed as its password.
fn rekeyed(
    vault: String,
    my_key: &DeviceVaultKey,
    word: ks::MoveWord,
    previous_keyfile: Option<Vec<u8>>,
    typed_password: Option<Zeroizing<Vec<u8>>>,
) -> Result<ks::RekeyedVault, SyncVerbError> {
    Ok(ks::RekeyedVault {
        vault: vault_id(vault)?,
        vault_key: my_key.shared(),
        word,
        previous_keyfile: previous_keyfile.map(synced_keyfile_key).transpose()?,
        typed_password,
    })
}

#[cfg(test)]
mod tests {
    use keys_pairing::vault_seal::{HOLDER_PROOF_BYTES, KEYFILE_COMMITMENT_BYTES};

    use super::*;

    /// A code typed wrong is told no more than another device's is.
    #[test]
    fn what_isnt_a_code_is_refused_as_another_devices() {
        let vouch = |code: &str| SyncRekeyVouch {
            moved: SyncOfferedMove {
                epoch: 2,
                doc_id: vec![1; 32],
                keyfile_commitment: vec![2; KEYFILE_COMMITMENT_BYTES],
                holder_proof: vec![3; HOLDER_PROOF_BYTES],
            },
            device_id: vec![0; 32],
            code: code.to_owned(),
        };
        assert!(vouch("tsrf 9b9r 39pe").word().is_ok());
        for typed in ["", "TSRF-9B9R", "TSRF-9B9R-39PU"] {
            assert!(matches!(
                vouch(typed).word(),
                Err(SyncVerbError::RekeyRefused {
                    reason: SyncRekeyRefused::CodeDiffers
                })
            ));
        }
    }
}
