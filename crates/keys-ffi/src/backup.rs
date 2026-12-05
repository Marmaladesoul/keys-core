//! The disaster-recovery backup across the FFI: the account's backup key,
//! sealing a backup, and opening one with the recovery code.
//!
//! **The backup key** ([`BackupKey`]) is kept beside the account's keys,
//! behind the app's unlock, as its stored form. It holds only the public
//! half, with the recovery key's signature over it, so nothing on a device
//! opens a backup. A new account gets one from its recovery secret while
//! the code is still in memory ([`PairingRecoverySecret::backup_key`]); an
//! account without one sets it up by typing its code once
//! ([`set_up_backup_key`]); a new device gets it in its pairing bundle.
//! The backup public key is device-confidential: keep it out of logs and
//! never send it to a Person.
//!
//! **Sealing** ([`seal_backup`]) takes each vault's contents as opaque bytes
//! and hands back the whole file: what goes in a vault's contents, and where
//! the file is written, are the client's. **Opening** ([`open_backup`])
//! takes the file and the typed code, and refuses the whole file on any
//! fault. Every typed code handed in is wiped.

// uniffi exports take owned arguments.
#![allow(clippy::needless_pass_by_value)]

use std::sync::Arc;

use keys_account::backup::{self as bk, BackupKeyError, BackupKeyRecord, OpenError, SealError};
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
    /// isn't 16 bytes, or a vault is larger than the format counts.
    #[error("the backup can't be written as given")]
    Invalid,
    /// A device id that isn't 32 bytes.
    #[error("a device id must be 32 bytes")]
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
        )?))
    }
}

/// Sets up the backup key of an account made without one, from its
/// recovery code typed once. The code is checked against the account before
/// anything is signed, and wiped.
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
    let vaults = vaults
        .into_iter()
        .map(|vault| {
            let contents = Zeroizing::new(vault.contents);
            let id: [u8; VAULT_ID_BYTES] = vault
                .vault_id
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

/// A backup that opened under the recovery code, its writer vouched for.
#[derive(uniffi::Record)]
pub struct OpenedBackup {
    /// When it was written, in Unix seconds by the writer's clock.
    pub written_at: u64,
    pub device_id: Vec<u8>,
    pub device_name: String,
    /// The replacements of the account's keys between the recovery key's
    /// signature on the backup key and the writer, and how many of them the
    /// recovery key signed. Of two backups, prefer more recovery-signed
    /// replacements, then more replacements, then the later write.
    pub replacements: u32,
    pub recovery_signed_replacements: u32,
    /// Whether every replacement was signed by the recovery key. Otherwise
    /// one was signed by the identity key it replaced, which a lost device
    /// holds too: say so.
    pub vouched_by_code: bool,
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
    Ok(OpenedBackup {
        written_at: opened.written_at,
        device_id: opened.device_id.to_vec(),
        device_name: opened.device_name,
        replacements: opened.chain.links,
        recovery_signed_replacements: opened.chain.recovery_links,
        vouched_by_code,
        vaults: opened
            .vaults
            .into_iter()
            .map(|vault| BackupVaultContents {
                vault_id: vault.id.to_vec(),
                contents: vault.contents.to_vec(),
            })
            .collect(),
    })
}

/// Reads a typed code back, wiping the text.
fn read_code(typed_code: String) -> Result<keys_pairing::RecoverySecret, BackupFfiError> {
    let typed = Zeroizing::new(typed_code);
    keys_account::parse_recovery_code(&typed).map_err(|_| BackupFfiError::RecoveryCodeUnreadable)
}
