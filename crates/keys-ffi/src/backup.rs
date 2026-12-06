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
//! **Sealing** ([`seal_backup`]) takes each vault's contents as opaque bytes
//! and hands back the whole file: what goes in a vault's contents, and where
//! the file is written, are the client's. **Opening** ([`open_backup`])
//! takes the file and the typed code, and refuses the whole file on any
//! fault; of several that open, [`choose_backup`] says which to restore.
//! Every typed code handed in is wiped. Vault contents are wiped wherever
//! core holds them; the copies uniffi makes crossing the boundary, and the
//! client's own, are the client's to keep short-lived.

// uniffi exports take owned arguments.
#![allow(clippy::needless_pass_by_value)]

use std::sync::Arc;

use keys_account::backup::{
    self as bk, BackupKeyError, BackupKeyRecord, Choice, OpenError, SealError, Standing,
};
use keys_account::fleet::record::VAULT_ID_BYTES;
use keys_pairing::backup::BackupSealError;
use zeroize::Zeroizing;

use crate::account::key32;
use crate::pairing::{PairingAccountKeys, PairingRecoverySecret};

/// Errors from backup calls. None carries anything of the code.
#[derive(Debug, thiserror::Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum BackupFfiError {
    /// The typed code isn't a recovery code: check it with
    /// `read_recovery_code` for where.
    #[error("not a recovery code")]
    RecoveryCodeUnreadable,
    /// A well-formed recovery code, but not this account's. Nothing was
    /// signed.
    #[error("that is not this account's recovery code")]
    NotThisAccount,
    /// A backup key's stored form that doesn't read back.
    #[error("the stored backup key is damaged")]
    BackupKeyDamaged,
    /// The backup key isn't vouched for by the account given: its recovery
    /// key didn't sign it, or its chain doesn't reach the account's
    /// identity key. Nothing was sealed.
    #[error("the backup key isn't vouched for by this account")]
    BackupKeyNotVouched,
    /// The device name isn't a display name, a vault id is given twice or
    /// isn't 16 bytes, or a vault is larger than the format counts; or more
    /// backups to choose between than an index counts.
    #[error("the backup can't be written as given")]
    Invalid,
    /// A device id or writer identity that isn't 32 bytes.
    #[error("a device id or writer identity must be 32 bytes")]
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
    /// Sealed in a way this Keys doesn't know.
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
        }
    }
}

impl From<SealError> for BackupFfiError {
    fn from(error: SealError) -> Self {
        match error {
            SealError::WriterNotVouched => Self::BackupKeyNotVouched,
            SealError::Invalid | SealError::Seal(BackupSealError::TooLarge) => Self::Invalid,
            SealError::Seal(BackupSealError::Random) => Self::Random,
            SealError::Seal(BackupSealError::UnusableKey) => Self::BackupKeyDamaged,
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
    /// what [`seal_backup`] checks first.
    #[must_use]
    pub fn vouches_for(&self, account: Arc<PairingAccountKeys>) -> bool {
        self.inner.vouches_for(&account.inner)
    }
}

#[uniffi::export]
impl PairingRecoverySecret {
    /// The account's backup key, signed while the code is still in memory
    /// at account creation.
    ///
    /// # Errors
    /// [`BackupFfiError::NotThisAccount`] if `account` isn't this secret's
    /// account.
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
/// [`BackupFfiError::NotThisAccount`] for another account's.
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

/// One vault in a backup: its 16-byte id and its contents, which the format
/// carries as they are. The contents are secrets: don't log them.
#[derive(uniffi::Record)]
pub struct BackupVaultContents {
    pub vault_id: Vec<u8>,
    pub contents: Vec<u8>,
}

/// Seals a backup of `vaults`, written by this device (`device_id`, named
/// `device_name`) at `written_at` (Unix seconds), signed by `account` and
/// sealed to `backup_key`. Hands back the whole file, for the client to
/// write in place of the last one.
///
/// # Errors
/// [`BackupFfiError::BackupKeyNotVouched`] if `backup_key` doesn't vouch
/// for `account`; [`BackupFfiError::Invalid`] or
/// [`BackupFfiError::InvalidKeyLength`] for what can't be written;
/// [`BackupFfiError::Random`].
#[uniffi::export]
pub fn seal_backup(
    account: Arc<PairingAccountKeys>,
    backup_key: Arc<BackupKey>,
    device_id: Vec<u8>,
    device_name: String,
    written_at: u64,
    vaults: Vec<BackupVaultContents>,
) -> Result<Vec<u8>, BackupFfiError> {
    // Every vault's contents behind a wipe before any is checked, so a
    // refusal leaves none unwiped.
    let given: Vec<(Vec<u8>, Zeroizing<Vec<u8>>)> = vaults
        .into_iter()
        .map(|vault| (vault.vault_id, Zeroizing::new(vault.contents)))
        .collect();
    let vaults = given
        .into_iter()
        .map(|(id, contents)| {
            let id: [u8; VAULT_ID_BYTES] = id
                .as_slice()
                .try_into()
                .map_err(|_| BackupFfiError::Invalid)?;
            Ok(bk::BackupVault { id, contents })
        })
        .collect::<Result<Vec<_>, BackupFfiError>>()?;
    let writer = bk::BackupWriter {
        account: &account.inner,
        record: &backup_key.inner,
        device_id: key32(&device_id).map_err(|_| BackupFfiError::InvalidKeyLength)?,
        device_name: &device_name,
        written_at,
    };
    Ok(bk::seal(&writer, &vaults)?)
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
/// [`BackupFfiError::InvalidKeyLength`] for a writer identity that isn't 32
/// bytes, [`BackupFfiError::Invalid`] for more than an index counts.
#[uniffi::export]
pub fn choose_backup(backups: Vec<BackupStanding>) -> Result<Option<BackupChoice>, BackupFfiError> {
    let standings = backups
        .iter()
        .map(|backup| {
            Ok(Standing {
                generation: backup.generation,
                writer: key32(&backup.writer_identity)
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
    /// The vaults, as they were sealed. Secrets: don't log them.
    pub vaults: Vec<BackupVaultContents>,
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
    let opened = bk::open(&file, &secret)?;
    let vouched_by_code = opened.vouched_by_code();
    let standing = opened.standing();
    Ok(OpenedBackup {
        standing: BackupStanding {
            generation: standing.generation,
            writer_identity: standing.writer.to_vec(),
            written_at: standing.written_at,
        },
        device_id: opened.device_id.to_vec(),
        device_name: opened.device_name,
        vouched_by_code,
        backup_key: BackupKey::wrap(opened.record),
        vaults: opened
            .vaults
            .into_iter()
            .map(|mut vault| BackupVaultContents {
                vault_id: vault.id.to_vec(),
                // Moved out, not copied: no unwiped copy is left behind.
                contents: std::mem::take(&mut *vault.contents),
            })
            .collect(),
    })
}

/// Reads a typed code back, wiping the text.
fn read_code(typed_code: String) -> Result<keys_pairing::RecoverySecret, BackupFfiError> {
    let typed = Zeroizing::new(typed_code);
    keys_account::parse_recovery_code(&typed).map_err(|_| BackupFfiError::RecoveryCodeUnreadable)
}
