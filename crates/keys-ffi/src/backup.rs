//! The disaster-recovery backup across the FFI: the account's backup key,
//! sealing a backup, and opening one with the recovery code.
//!
//! **The backup key** ([`BackupKey`]) is kept beside the account's keys,
//! behind the app's unlock, as its stored form. It holds only the public
//! half, with the recovery key's signature over it, so nothing on a device
//! opens a backup. A new account gets one from its recovery secret while
//! the code is still in memory ([`PairingRecoverySecret::backup_key`]); an
//! account without one sets it up by typing its code once
//! ([`set_up_backup_key`]); a device sets it up again over the one it holds,
//! or over the one an opened backup carried ([`set_up_backup_key_again`]),
//! one generation on; a new device gets it in its pairing bundle.
//! The backup public key is device-confidential: keep it out of logs and
//! never send it to a Person.
//!
//! **Writing** ([`write_backup`]) is the call a client makes on each
//! trigger: it hands over every vault the device holds, with its file,
//! keyfile and password, and the account's latest fleet read; core keeps
//! the user's own vaults, leaves out every vault shared in by a Person,
//! checks each synced vault against the account's index, adds the account
//! section, signs and seals, and hands back the whole file. Where the file
//! is written, and replacing the last one atomically, are the client's.
//! **Opening** ([`open_backup`]) takes the file and the typed code, and
//! refuses the whole file on any fault; of several that open,
//! [`choose_backup`] says which to restore. Every typed code handed in is
//! wiped. Vault files, keyfiles, passwords and the fleet's secrets are
//! wiped wherever core holds them; the copies uniffi makes crossing the
//! boundary, and the client's own, are the client's to keep short-lived.
//!
//! **After Lost or Stolen** the account's keys are replaced, and the backup
//! key must be carried past the replacement or every later write is
//! refused as not vouched for: the device that ran it carries its record
//! past the plan's replacement ([`FleetLostOrStolenPlan::carry_backup_key`]),
//! and each survivor past the replacement it follows
//! ([`FleetSuccession::carry_backup_key`]), even while locked.

// uniffi exports take owned arguments.
#![allow(clippy::needless_pass_by_value)]

use std::sync::Arc;

use keys_account::backup::{
    self as bk, BackupKeyError, BackupKeyRecord, Choice, OpenError, SealError, SnapshotRefused,
    Standing, VaultKind, VaultOrigin,
};
use keys_pairing::backup::BackupSealError;
use zeroize::Zeroizing;

use crate::account::{id32, key32, signing_key};
use crate::fleet::FleetKey;
use crate::pairing::{PairingAccountKeys, PairingRecoverySecret};
use crate::removal::{FleetLostOrStolenPlan, FleetSuccession, write_document};

/// Errors from backup calls. None carries anything of the code.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum BackupFfiError {
    /// The typed code isn't a recovery code: check it with
    /// `read_recovery_code` for where.
    #[error("not a recovery code")]
    RecoveryCodeUnreadable,
    /// A well-formed recovery code, but not this account's. Nothing was
    /// signed.
    #[error("that is not this account's recovery code")]
    NotThisAccount,
    /// A backup key's stored form that doesn't read back, including one
    /// stored before suite 2 (an X25519 key, deleted with no reader kept):
    /// either way, the backup key is set up again from the recovery code.
    #[error("the stored backup key is damaged")]
    BackupKeyDamaged,
    /// The backup key isn't vouched for by the account given: its recovery
    /// key didn't sign it, or its chain doesn't reach the account's
    /// identity key. Nothing was sealed.
    #[error("the backup key isn't vouched for by this account")]
    BackupKeyNotVouched,
    /// The device name or a vault's name isn't a display name, a vault id
    /// is given twice or isn't 16 bytes, or a vault is larger than the
    /// format counts; or more backups to choose between than an index
    /// counts.
    #[error("the backup can't be written as given")]
    Invalid,
    /// A synced vault the account's index doesn't have: say so, and write
    /// it as local only if it no longer syncs here.
    #[error("a synced vault the account doesn't index")]
    VaultNotIndexed { vault_id: Vec<u8> },
    /// A synced vault at an epoch past the account's index: the read handed
    /// in is older than what the device holds. Read again.
    #[error("a synced vault at an epoch the account hasn't reached")]
    VaultAheadOfIndex { vault_id: Vec<u8> },
    /// A synced vault without its keyfile, or any vault with an empty one:
    /// it would never open from the backup.
    #[error("a vault without a usable keyfile")]
    VaultWithoutKeyfile { vault_id: Vec<u8> },
    /// A vault given as local whose id the account's index has: it would
    /// come back as a local vault, never re-keyed. Give it as synced, or,
    /// for a copy that no longer syncs here, an id of its own.
    #[error("a vault given as local that the account indexes")]
    VaultIndexedButLocal { vault_id: Vec<u8> },
    /// The fleet ticket isn't a write ticket for the document the fleet
    /// read is of.
    #[error("the fleet ticket isn't the fleet document's")]
    FleetTicketMismatch,
    /// The fleet read is of an epoch other than the one the device
    /// accepted (a read that doesn't know its epoch counts as the account's
    /// first document's, 0), or of a document the account's keys have been
    /// replaced from: read the document the device is at.
    #[error("the fleet read isn't of the epoch this device accepted")]
    FleetOutOfStep,
    /// The account's keys weren't replaced in this read or plan as the
    /// backup key can follow: no replacement here, or one not authorised
    /// from the keys the backup key's chain ends at.
    #[error("no replacement of the account's keys the backup key can follow")]
    NoReplacementToFollow,
    /// The recovery code replaced the account's keys at a backup generation
    /// no higher than that of the backup key this device holds: it was set
    /// up again here, apart from the device that ran the replacement, or it
    /// already carried past a higher replacement of the same keys. It
    /// doesn't vouch for the new keys: ask for the recovery code and set it
    /// up again ([`set_up_backup_key_again`] over it).
    #[error(
        "the backup key is out of step with the replacement: set it up again from the recovery code"
    )]
    BackupKeyOutOfStep,
    /// A device id that isn't 32 bytes, or a writer identity that isn't an
    /// identity key's length.
    #[error("a device id or writer identity isn't its type's length")]
    InvalidKeyLength,
    /// The system random source failed.
    #[error("the system random source failed")]
    Random,
    /// Not a Keys backup.
    #[error("not a Keys backup")]
    NotABackup,
    /// Made by a newer Keys.
    #[error("made by a newer Keys")]
    NewerFormat,
    /// Sealed in a way this Keys doesn't know: a suite other than X-Wing's,
    /// including the deleted X25519-only suite 1.
    #[error("sealed in a way this Keys doesn't know")]
    UnknownSuite,
    /// The backup belongs to a different recovery code. Told before
    /// anything is decrypted.
    #[error("this backup belongs to a different recovery code")]
    WrongCode,
    /// Changed, cut short, or reordered: nothing of it is used.
    #[error("the backup is damaged")]
    Damaged,
    /// It opens, but isn't a backup Keys wrote.
    #[error("the backup isn't one Keys wrote")]
    Malformed,
    /// It opens, but the recovery code doesn't vouch for whoever wrote it.
    #[error("the backup's writer isn't vouched for by the recovery code")]
    WriterNotVouched,
}

impl From<BackupKeyError> for BackupFfiError {
    fn from(error: BackupKeyError) -> Self {
        match error {
            BackupKeyError::Malformed | BackupKeyError::ChainTooLong => Self::BackupKeyDamaged,
            BackupKeyError::NotTheRecoveryKey => Self::NotThisAccount,
            BackupKeyError::NotVouched => Self::BackupKeyNotVouched,
            BackupKeyError::OutOfStep => Self::BackupKeyOutOfStep,
            BackupKeyError::Random => Self::Random,
        }
    }
}

impl From<SealError> for BackupFfiError {
    fn from(error: SealError) -> Self {
        match error {
            SealError::WriterNotVouched => Self::BackupKeyNotVouched,
            SealError::Invalid | SealError::Seal(BackupSealError::TooLarge) => Self::Invalid,
            SealError::Seal(BackupSealError::Random) => Self::Random,
        }
    }
}

impl From<SnapshotRefused> for BackupFfiError {
    fn from(refused: SnapshotRefused) -> Self {
        match refused {
            SnapshotRefused::NotIndexed(id) => Self::VaultNotIndexed {
                vault_id: id.to_vec(),
            },
            SnapshotRefused::AheadOfIndex(id) => Self::VaultAheadOfIndex {
                vault_id: id.to_vec(),
            },
            SnapshotRefused::NoKeyfile(id) => Self::VaultWithoutKeyfile {
                vault_id: id.to_vec(),
            },
            SnapshotRefused::LocalButIndexed(id) => Self::VaultIndexedButLocal {
                vault_id: id.to_vec(),
            },
        }
    }
}

impl From<OpenError> for BackupFfiError {
    fn from(error: OpenError) -> Self {
        match error {
            OpenError::NotABackup => Self::NotABackup,
            OpenError::NewerFormat => Self::NewerFormat,
            OpenError::UnknownSuite => Self::UnknownSuite,
            OpenError::WrongCode => Self::WrongCode,
            OpenError::Damaged => Self::Damaged,
            OpenError::Malformed => Self::Malformed,
            OpenError::WriterNotVouched => Self::WriterNotVouched,
        }
    }
}

/// The account's backup key: its public half, signed by the recovery key,
/// and the replacements of the account's keys since.
#[derive(uniffi::Object)]
pub struct BackupKey {
    inner: BackupKeyRecord,
}

impl BackupKey {
    pub(crate) fn wrap(inner: BackupKeyRecord) -> Arc<Self> {
        Arc::new(Self { inner })
    }

    pub(crate) fn inner(&self) -> &BackupKeyRecord {
        &self.inner
    }
}

#[uniffi::export]
impl BackupKey {
    /// Reads the stored form back. Only its form is checked; whether it is
    /// the account's, by [`Self::vouches_for`].
    ///
    /// # Errors
    /// [`BackupFfiError::BackupKeyDamaged`].
    #[uniffi::constructor]
    pub fn from_stored(stored: Vec<u8>) -> Result<Arc<Self>, BackupFfiError> {
        Ok(Self::wrap(BackupKeyRecord::from_bytes(&stored)?))
    }

    /// The stored form, to keep beside the account's keys. Not a secret,
    /// but device-confidential: don't log it.
    #[must_use]
    pub fn stored_form(&self) -> Vec<u8> {
        self.inner.to_bytes()
    }

    /// Whether this is `account`'s backup key, as its current keys stand:
    /// what [`write_backup`] checks first.
    #[must_use]
    pub fn vouches_for(&self, account: Arc<PairingAccountKeys>) -> bool {
        self.inner.vouches_for(&account.inner)
    }

    /// Whether the recovery code signed the last replacement of the
    /// account's keys (Lost or Stolen, run with the code), as `account` has
    /// them now. A vault the account doesn't index is put back
    /// ([`crate::SyncService::put_back_vault`]) only then, so offer it only
    /// then. Otherwise a lost device could have run it, and chosen which
    /// devices are in the account: say it wasn't confirmed with the code, and
    /// suggest running Lost or Stolen with it. `false` too where this key can't tell: it is out of
    /// step with the account, or was set up again since.
    #[must_use]
    pub fn replaced_by_code(&self, account: Arc<PairingAccountKeys>) -> bool {
        self.inner.replaced_by_code(&account.inner)
    }
}

#[uniffi::export]
impl PairingRecoverySecret {
    /// The account's backup key, signed while the code is still in memory
    /// at account creation.
    ///
    /// # Errors
    /// [`BackupFfiError::NotThisAccount`] if `account` isn't this secret's
    /// account; [`BackupFfiError::Random`] if the system random source
    /// fails (the recovery key signs hedged).
    pub fn backup_key(
        &self,
        account: Arc<PairingAccountKeys>,
    ) -> Result<Arc<BackupKey>, BackupFfiError> {
        Ok(BackupKey::wrap(BackupKeyRecord::set_up(
            &self.inner,
            &account.inner,
            None,
        )?))
    }
}

/// Sets up the backup key of an account that never had one, from its
/// recovery code typed once. The code is checked against the account before
/// anything is signed, and wiped. Never for an account that had one: that
/// is [`set_up_backup_key_again`], or files under the old one keep their
/// rank.
///
/// # Errors
/// [`BackupFfiError::RecoveryCodeUnreadable`] for a code that doesn't read,
/// [`BackupFfiError::NotThisAccount`] for another account's,
/// [`BackupFfiError::Random`] if the system random source fails (the
/// recovery key signs hedged).
#[uniffi::export]
pub fn set_up_backup_key(
    account: Arc<PairingAccountKeys>,
    typed_code: String,
) -> Result<Arc<BackupKey>, BackupFfiError> {
    let secret = read_code(typed_code)?;
    Ok(BackupKey::wrap(BackupKeyRecord::set_up(
        &secret,
        &account.inner,
        None,
    )?))
}

/// Sets the account's backup key up again from its recovery code typed
/// once, over `previous`: the one the device holds, or, when restoring, the
/// highest-generation one of every backup that opened
/// ([`OpenedBackup::backup_key`]), not only the one restored from. It is one
/// generation past `previous`, so it outranks every backup written under
/// it, a lost device's among them. `previous` need only be the account's
/// under its recovery key, not vouch for its current keys.
///
/// # Errors
/// As [`set_up_backup_key`]; [`BackupFfiError::BackupKeyNotVouched`] if
/// `previous` isn't this account's.
#[uniffi::export]
pub fn set_up_backup_key_again(
    account: Arc<PairingAccountKeys>,
    typed_code: String,
    previous: Arc<BackupKey>,
) -> Result<Arc<BackupKey>, BackupFfiError> {
    let secret = read_code(typed_code)?;
    Ok(BackupKey::wrap(BackupKeyRecord::set_up(
        &secret,
        &account.inner,
        Some(previous.inner()),
    )?))
}

/// Whether one of the user's own vaults syncs.
#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupVaultKind {
    /// On this device only.
    Local,
    /// Synced through the account, at this epoch: the one whose keyfile
    /// goes beside the file.
    Synced { epoch: u64 },
}

impl From<VaultKind> for BackupVaultKind {
    fn from(kind: VaultKind) -> Self {
        match kind {
            VaultKind::Local => Self::Local,
            VaultKind::Synced { epoch } => Self::Synced { epoch },
        }
    }
}

/// Where a vault this device holds came from.
#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupVaultOrigin {
    /// The user's own, on this device only.
    Local,
    /// The user's own, synced through the account. A device mid-re-key
    /// gives the epoch it holds, with that epoch's file and keyfile.
    Synced { epoch: u64 },
    /// Shared in by a Person: left out of the backup entirely.
    SharedIn,
}

/// A vault this device holds, as [`write_backup`] takes it. The file,
/// keyfile and password are secrets: don't log them.
#[derive(uniffi::Record)]
pub struct BackupVaultInput {
    /// The vault's 16-byte id: its sync id if it syncs, otherwise any id
    /// the client keeps for it that no other vault has.
    pub vault_id: Vec<u8>,
    /// Its name as the user sees it.
    pub name: String,
    pub origin: BackupVaultOrigin,
    /// The `.kdbx` file's bytes, as they stand at the epoch whose keyfile
    /// goes beside them.
    pub kdbx: Vec<u8>,
    pub keyfile: Option<Vec<u8>>,
    pub password: Option<String>,
}

/// One of the user's own vaults, as a backup gives it back. The file,
/// keyfile and password are secrets: don't log them. The name is the
/// writer's word: never build a path from it unchecked.
#[derive(uniffi::Record)]
pub struct BackupVault {
    pub vault_id: Vec<u8>,
    pub name: String,
    pub kind: BackupVaultKind,
    pub kdbx: Vec<u8>,
    pub keyfile: Option<Vec<u8>>,
    pub password: Option<String>,
}

/// The account section of a backup: where the account's fleet document is,
/// and what opens and writes it. Secrets: don't log them.
#[derive(uniffi::Record)]
pub struct BackupAccountSection {
    pub fleet_doc_id: Vec<u8>,
    /// The fleet epoch the writer had accepted.
    pub fleet_epoch: u64,
    pub fleet_key: Arc<FleetKey>,
    /// The fleet document's write ticket.
    pub fleet_ticket: Vec<u8>,
}

/// Writes a backup: the call a client makes on each trigger. From every
/// vault this device holds (`vaults`), it keeps the user's own, local and
/// synced, and leaves out each one shared in by a Person; checks every
/// synced vault against the account's index in `fleet` (the latest read of
/// the account's fleet document, at the epoch this device accepted,
/// `accepted_epoch`); adds the account section (the document, the key it
/// was read with and `fleet_ticket`, its write ticket); and signs it as
/// this device (`device_id`, named `device_name`) with `account`'s identity
/// key at `written_at` (Unix seconds), sealed to `backup_key`. Hands back
/// the whole file, for the client to write in place of the last one.
///
/// # Errors
/// [`BackupFfiError::BackupKeyNotVouched`] if `backup_key` doesn't vouch
/// for `account` (after Lost or Stolen, until it is carried past the
/// replacement); [`BackupFfiError::FleetTicketMismatch`],
/// [`BackupFfiError::FleetOutOfStep`]; a vault refused
/// ([`BackupFfiError::VaultNotIndexed`],
/// [`BackupFfiError::VaultAheadOfIndex`],
/// [`BackupFfiError::VaultWithoutKeyfile`],
/// [`BackupFfiError::VaultIndexedButLocal`]); [`BackupFfiError::Invalid`] or
/// [`BackupFfiError::InvalidKeyLength`] for what can't be written;
/// [`BackupFfiError::Random`].
#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn write_backup(
    account: Arc<PairingAccountKeys>,
    backup_key: Arc<BackupKey>,
    fleet: Arc<FleetSuccession>,
    accepted_epoch: u64,
    fleet_ticket: Vec<u8>,
    device_id: Vec<u8>,
    device_name: String,
    written_at: u64,
    vaults: Vec<BackupVaultInput>,
) -> Result<Vec<u8>, BackupFfiError> {
    // Every secret behind a wipe before anything is checked, so a refusal
    // leaves none unwiped.
    let fleet_ticket = Zeroizing::new(fleet_ticket);
    let given: Vec<_> = vaults
        .into_iter()
        .map(|vault| {
            (
                vault.vault_id,
                vault.name,
                vault.origin,
                Zeroizing::new(vault.kdbx),
                vault.keyfile.map(Zeroizing::new),
                vault.password.map(Zeroizing::new),
            )
        })
        .collect();
    let view = fleet.view();
    if write_document(&fleet_ticket) != Some(view.doc_id) {
        return Err(BackupFfiError::FleetTicketMismatch);
    }
    // A read of the account's first document doesn't know its epoch: 0.
    // A document the account's current keys were replaced into is one the
    // account has left, whose key and ticket a lost device may hold.
    let moved_on = view
        .replacing
        .as_ref()
        .is_some_and(|replacement| replacement.identity() == account.inner.identity_public_key());
    if view.epoch.unwrap_or(0) != accepted_epoch || moved_on {
        return Err(BackupFfiError::FleetOutOfStep);
    }
    let held = given
        .into_iter()
        .map(|(id, name, origin, kdbx, keyfile, password)| {
            Ok(bk::DeviceVault {
                id: id
                    .as_slice()
                    .try_into()
                    .map_err(|_| BackupFfiError::Invalid)?,
                name,
                origin: match origin {
                    BackupVaultOrigin::Local => VaultOrigin::Own(VaultKind::Local),
                    BackupVaultOrigin::Synced { epoch } => {
                        VaultOrigin::Own(VaultKind::Synced { epoch })
                    }
                    BackupVaultOrigin::SharedIn => VaultOrigin::SharedIn,
                },
                kdbx,
                keyfile,
                password,
            })
        })
        .collect::<Result<Vec<_>, BackupFfiError>>()?;
    let own = bk::snapshot(&view.vaults, held)?;
    let section = bk::BackupAccount {
        fleet_doc: view.doc_id,
        fleet_epoch: accepted_epoch,
        fleet_key: keys_pairing::FleetKey::from_stored(&fleet.key().inner().to_stored())
            .map_err(|_| BackupFfiError::Invalid)?,
        fleet_ticket,
        people: bk::PeopleSecrets::default(),
    };
    let writer = bk::BackupWriter {
        account: &account.inner,
        record: &backup_key.inner,
        device_id: id32(&device_id).map_err(|_| BackupFfiError::InvalidKeyLength)?,
        device_name: &device_name,
        written_at,
    };
    Ok(bk::seal(&writer, Some(&section), &own)?)
}

#[uniffi::export]
impl FleetLostOrStolenPlan {
    /// The backup key carried past this plan's replacement of the account's
    /// keys, under the account's recovery key `account_recovery`: store it
    /// in place of `previous` with the new account keys. Without it, every
    /// later backup is refused as not vouched for. A run planned again after
    /// the backup key was set up again can be out of step with its own
    /// replacement: store the new account keys all the same, then set the
    /// backup key up again from the code.
    ///
    /// # Errors
    /// [`BackupFfiError::InvalidKeyLength`];
    /// [`BackupFfiError::BackupKeyNotVouched`] if `previous` isn't the
    /// account's under `account_recovery`;
    /// [`BackupFfiError::NoReplacementToFollow`] if the replacement isn't
    /// authorised from the keys `previous` ends at;
    /// [`BackupFfiError::BackupKeyOutOfStep`] if the recovery code signed it
    /// at a generation `previous` has reached or passed (ask for the code
    /// and set the backup key up again over `previous`);
    /// [`BackupFfiError::BackupKeyDamaged`] if its chain is full.
    pub fn carry_backup_key(
        &self,
        previous: Arc<BackupKey>,
        account_recovery: Vec<u8>,
    ) -> Result<Arc<BackupKey>, BackupFfiError> {
        carry(&previous, &self.plan().replacement, &account_recovery)
    }
}

#[uniffi::export]
impl FleetSuccession {
    /// The backup key carried past the replacement of the account's keys
    /// this read follows (the one [`crate::fleet::FleetReadResult::replacement`]
    /// shows), under the account's recovery key `account_recovery`: store
    /// it in place of `previous` as this device follows that replacement,
    /// and only then. A device that carried past one replacement and then
    /// follows another from the same document that outranks it (the old
    /// identity key's twin, or a recovery-signed one) carries past that one
    /// instead. Needs no unlock, so a locked device carries it too; it
    /// vouches for the new keys once they are taken up. Carrying it again is
    /// harmless. `None`: the account's keys weren't replaced from this
    /// document.
    ///
    /// Under the sync service, carry it before naming the move
    /// ([`crate::SyncService::set_account`]), after which its reads are of the
    /// new document and show no replacement. The device that ran the
    /// replacement names the move once the service's read shows it.
    ///
    /// # Errors
    /// [`BackupFfiError::InvalidKeyLength`];
    /// [`BackupFfiError::BackupKeyNotVouched`] if `previous` isn't the
    /// account's under `account_recovery`;
    /// [`BackupFfiError::NoReplacementToFollow`] if the replacement isn't
    /// authorised from the keys `previous` ends at;
    /// [`BackupFfiError::BackupKeyOutOfStep`] if the recovery code signed it
    /// at a generation `previous` has reached or passed (ask for the code
    /// and set the backup key up again over `previous`);
    /// [`BackupFfiError::BackupKeyDamaged`] if its chain is full.
    pub fn carry_backup_key(
        &self,
        previous: Arc<BackupKey>,
        account_recovery: Vec<u8>,
    ) -> Result<Option<Arc<BackupKey>>, BackupFfiError> {
        self.view()
            .replacing
            .as_ref()
            .map(|replacement| carry(&previous, replacement, &account_recovery))
            .transpose()
    }
}

/// The backup generation a replacement of `account` the recovery key signs
/// raises the account to, run by a device holding `backup_key` (`None` for
/// a device without one), which must vouch for `account`.
pub(crate) fn code_link_generation(
    backup_key: Option<&BackupKey>,
    account: &PairingAccountKeys,
) -> Result<u32, BackupKeyError> {
    BackupKeyRecord::code_link_generation(backup_key.map(BackupKey::inner), &account.inner)
}

/// `previous` carried past `replacement`, under `recovery`.
fn carry(
    previous: &BackupKey,
    replacement: &keys_account::fleet::AccountReplacement,
    recovery: &[u8],
) -> Result<Arc<BackupKey>, BackupFfiError> {
    let recovery = key32(recovery).map_err(|_| BackupFfiError::InvalidKeyLength)?;
    previous.inner.chain(&recovery)?;
    let carried = previous
        .inner
        .carried_past(replacement, &recovery)
        .map_err(|error| match error {
            BackupKeyError::NotVouched => BackupFfiError::NoReplacementToFollow,
            other => other.into(),
        })?;
    Ok(BackupKey::wrap(carried))
}

/// What [`choose_backup`] weighs of a backup that opened.
#[derive(uniffi::Record, Clone)]
pub struct BackupStanding {
    /// Raised only by the recovery code: by setting the backup key up again
    /// or replacing the account's keys with it.
    pub generation: u32,
    /// The account identity key that signed it.
    pub writer_identity: Vec<u8>,
    /// When it says it was written, in Unix seconds by the writer's clock.
    pub written_at: u64,
}

/// Which of several backups to restore.
#[derive(uniffi::Enum, Debug, PartialEq, Eq)]
pub enum BackupChoice {
    /// This one: the latest of the highest generation, all by one writer.
    Preferred { index: u32 },
    /// These, the highest generation, are by more than one writer: the code
    /// can't tell which a lost device wrote, so the user chooses. Show each
    /// one's device name, as the claim it is, and when it was written.
    Disagree { indices: Vec<u32> },
}

/// Which of the backups that opened to restore, by their index in
/// `backups`; none for none.
///
/// # Errors
/// [`BackupFfiError::InvalidKeyLength`] for a writer identity that isn't an
/// identity key's length, [`BackupFfiError::Invalid`] for more than an
/// index counts.
#[uniffi::export]
pub fn choose_backup(backups: Vec<BackupStanding>) -> Result<Option<BackupChoice>, BackupFfiError> {
    let standings = backups
        .iter()
        .map(|backup| {
            Ok(Standing {
                generation: backup.generation,
                writer: signing_key(&backup.writer_identity)
                    .map_err(|_| BackupFfiError::InvalidKeyLength)?,
                written_at: backup.written_at,
            })
        })
        .collect::<Result<Vec<_>, BackupFfiError>>()?;
    let index = |at: usize| u32::try_from(at).map_err(|_| BackupFfiError::Invalid);
    bk::choose(&standings)
        .map(|choice| match choice {
            Choice::Preferred(at) => Ok(BackupChoice::Preferred { index: index(at)? }),
            Choice::Disagree(at) => Ok(BackupChoice::Disagree {
                indices: at.into_iter().map(index).collect::<Result<_, _>>()?,
            }),
        })
        .transpose()
}

/// A backup that opened under the recovery code, its writer vouched for.
#[derive(uniffi::Record)]
pub struct OpenedBackup {
    /// Where it ranks, for [`choose_backup`], and when it was written.
    pub standing: BackupStanding,
    /// The writing device's id and name: the writer's claim, not proven.
    pub device_id: Vec<u8>,
    pub device_name: String,
    /// Whether every replacement of the account's keys between the backup
    /// key's binding and the writer was signed by the recovery key.
    /// Otherwise one was signed by the identity key it replaced, which a
    /// lost device holds too: say so.
    pub vouched_by_code: bool,
    /// The writer's backup key. A restore sets the backup key up again
    /// ([`set_up_backup_key_again`]) over the highest-generation one of every
    /// backup that opened, so the restored account outranks every file
    /// written before.
    pub backup_key: Arc<BackupKey>,
    /// The account section: what a restore rejoins the account with. None
    /// for a backup written before there was an account.
    pub account: Option<BackupAccountSection>,
    /// The user's own vaults, as they were written.
    pub vaults: Vec<BackupVault>,
}

/// Opens a backup with the typed recovery code, which is wiped. Anything
/// wrong refuses the whole file.
///
/// # Errors
/// [`BackupFfiError::RecoveryCodeUnreadable`] for a code that doesn't read
/// (check it with `read_recovery_code` for where); otherwise what was wrong
/// with the file.
#[uniffi::export]
pub fn open_backup(file: Vec<u8>, typed_code: String) -> Result<OpenedBackup, BackupFfiError> {
    let secret = read_code(typed_code)?;
    let mut opened = bk::open(&file, &secret)?;
    // The section is the writer's word, a lost device's included: its
    // ticket must at least be a write ticket for the document it names.
    if opened
        .account
        .as_ref()
        .is_some_and(|account| write_document(&account.fleet_ticket) != Some(account.fleet_doc))
    {
        return Err(BackupFfiError::Malformed);
    }
    let vouched_by_code = opened.vouched_by_code();
    let standing = opened.standing();
    Ok(OpenedBackup {
        standing: BackupStanding {
            generation: standing.generation,
            writer_identity: standing.writer.to_vec(),
            written_at: standing.written_at,
        },
        device_id: opened.device_id.as_bytes().to_vec(),
        device_name: opened.device_name,
        vouched_by_code,
        backup_key: BackupKey::wrap(opened.record),
        account: opened
            .account
            .take()
            .map(|mut account| BackupAccountSection {
                fleet_doc_id: account.fleet_doc.to_vec(),
                fleet_epoch: account.fleet_epoch,
                fleet_key: FleetKey::wrap(account.fleet_key),
                // Moved out, not copied, as everything below: no unwiped copy
                // is left behind.
                fleet_ticket: std::mem::take(&mut *account.fleet_ticket),
            }),
        vaults: opened
            .vaults
            .into_iter()
            .map(|mut vault| BackupVault {
                vault_id: vault.id.to_vec(),
                name: std::mem::take(&mut vault.name),
                kind: vault.kind.into(),
                kdbx: std::mem::take(&mut *vault.kdbx),
                keyfile: vault
                    .keyfile
                    .as_mut()
                    .map(|keyfile| std::mem::take(&mut **keyfile)),
                password: vault
                    .password
                    .as_mut()
                    .map(|password| std::mem::take(&mut **password)),
            })
            .collect(),
    })
}

/// Reads a typed code back, wiping the text.
fn read_code(typed_code: String) -> Result<keys_pairing::RecoverySecret, BackupFfiError> {
    let typed = Zeroizing::new(typed_code);
    keys_account::parse_recovery_code(&typed).map_err(|_| BackupFfiError::RecoveryCodeUnreadable)
}
