//! What a holder of the account identity key can make around the seam:
//! for adversarial tests and test drivers to show the backup handles it.
//! Never what a client calls.

use keys_pairing::{AccountKeys, DeviceKeys, FleetKey, PairingError, RecoverySecret};

use super::{BackupKeyError, BackupKeyRecord};
use crate::fleet::record::RecordError;
use crate::fleet::{AccountReplacement, MAX_SURVIVORS, ReplacementSigner};
use crate::statement::DOC_ID_BYTES;
use crate::{DeviceEnrolment, EnrolmentRequest};

/// The stand-in fleet document each padding replacement leaves, and the one
/// it names: a replacement needs them to differ, and nothing reads them.
const STAND_IN_FROM_DOC: [u8; DOC_ID_BYTES] = [1; DOC_ID_BYTES];
const STAND_IN_TO_DOC: [u8; DOC_ID_BYTES] = [2; DOC_ID_BYTES];
/// The stand-in fleet epoch: any after the account's first (epoch 0).
const STAND_IN_EPOCH: u64 = 1;

/// Why [`pad_record`] stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PadError {
    #[error("the system random source failed")]
    Random,
    #[error(transparent)]
    Record(#[from] RecordError),
    /// The record refused the link: [`BackupKeyError::ChainTooLong`] past
    /// the longest chain a record holds.
    #[error(transparent)]
    BackupKey(#[from] BackupKeyError),
}

impl From<PairingError> for PadError {
    fn from(_: PairingError) -> Self {
        Self::Random
    }
}

impl From<crate::fleet::SealError> for PadError {
    fn from(error: crate::fleet::SealError) -> Self {
        match error {
            crate::fleet::SealError::Record(error) => Self::Record(error),
            crate::fleet::SealError::Random => Self::Random,
        }
    }
}

/// `record`, which vouches for `keys`, carried past `links` replacements of
/// them, each run by a fresh device enrolled under the keys it replaces and
/// naming the most survivors a replacement can. Each is signed by the
/// identity key it replaces (the longest chain a lost device holding the
/// account's keys can pad a record with) or, given the recovery secret, by
/// the recovery key (the longest record there is, its links carrying
/// SLH-DSA signatures). The last keys, and the record.
///
/// # Errors
/// [`PadError`]; [`PadError::BackupKey`] with
/// [`BackupKeyError::ChainTooLong`] once a link more than a record holds is
/// added.
pub fn pad_record(
    mut keys: AccountKeys,
    record: &BackupKeyRecord,
    links: usize,
    recovery_secret: Option<&RecoverySecret>,
) -> Result<(AccountKeys, BackupKeyRecord), PadError> {
    let recovery = keys.recovery_public_key();
    let mut record = record.clone();
    let fleet_key = FleetKey::generate()?;
    let stand_in_id =
        || -> Result<_, PadError> { Ok(DeviceKeys::generate()?.public_keys().signing) };
    for _ in 0..links {
        let current = &keys;
        let next = current.replaced()?;
        let remover = DeviceEnrolment::sign(
            current,
            &EnrolmentRequest::sign(&DeviceKeys::generate()?, stand_in_id()?, stand_in_id()?),
        )
        .map_err(RecordError::from)?;
        let others = (1..MAX_SURVIVORS)
            .map(|_| stand_in_id())
            .collect::<Result<Vec<_>, _>>()?;
        let signer = match recovery_secret {
            Some(secret) => ReplacementSigner::Recovery(secret),
            None => ReplacementSigner::AccountKey(current),
        };
        let link = AccountReplacement::sign(
            signer,
            &current.identity_public_key(),
            &recovery,
            &next,
            &STAND_IN_FROM_DOC,
            STAND_IN_EPOCH,
            &fleet_key,
            &STAND_IN_TO_DOC,
            &remover,
            std::iter::once(remover.device_id()).chain(others),
        )?;
        record = record.with_replacement(&link, &recovery)?;
        keys = next;
    }
    Ok((keys, record))
}
