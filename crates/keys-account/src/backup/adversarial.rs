//! What a holder of the account identity key can make around the seam:
//! for adversarial tests and test drivers to show the backup handles it.
//! Never what a client calls.

use keys_pairing::{AccountKeys, DeviceKeys, FleetKey, PairingError};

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

/// `record`, which vouches for `keys`, carried past `links` replacements of
/// them, each signed by the identity key it replaces, run by a fresh device
/// enrolled under it and naming the most survivors a replacement can: the
/// longest chain a lost device holding the account's keys can pad a record
/// with. The last keys, and the record.
///
/// # Errors
/// [`PadError`]; [`PadError::BackupKey`] with
/// [`BackupKeyError::ChainTooLong`] once a link more than a record holds is
/// added.
pub fn pad_record(
    mut keys: AccountKeys,
    record: &BackupKeyRecord,
    links: usize,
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
        let link = AccountReplacement::sign(
            ReplacementSigner::AccountKey(current),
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
