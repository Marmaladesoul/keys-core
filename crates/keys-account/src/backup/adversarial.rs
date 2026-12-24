//! What a holder of the account identity key can make around the seam:
//! for adversarial tests and test drivers to show the backup handles it.
//! Never what a client calls.

use keys_pairing::keys::ed25519_half;
use keys_pairing::{AccountKeys, DeviceKeys, FleetKey, PairingError, RecoverySecret};

use super::{BackupKeyError, BackupKeyRecord};
use crate::fleet::record::RecordError;
use crate::fleet::{AccountReplacement, CodeAuthority, MAX_SURVIVORS, ReplacementSigner};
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
    /// A link couldn't be signed.
    #[error(transparent)]
    Seal(#[from] crate::fleet::SealError),
}

impl From<PairingError> for PadError {
    fn from(_: PairingError) -> Self {
        Self::Random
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
    for _ in 0..links {
        let next = keys.replaced()?;
        let signer = match recovery_secret {
            Some(secret) => ReplacementSigner::Recovery(CodeAuthority {
                secret,
                generation: BackupKeyRecord::code_link_generation(Some(&record), &keys)?,
            }),
            None => ReplacementSigner::AccountKey(&keys),
        };
        let link = stand_in_link(&keys, &next, signer, &fleet_key)?;
        record = record.with_replacement(&link, &recovery)?;
        keys = next;
    }
    Ok((keys, record))
}

/// The binding of `record`, which is `keys`', with a chain that walks the
/// code's one link twice: the code replaces `keys`, the new identity key
/// signs a link back to `keys`, and the code's link comes again. What a
/// holder of both identity keys (or a forger of them) could make to count
/// the code's link twice; [`BackupKeyRecord::chain`] refuses it, as a
/// chain may not pass an identity key twice. Returns the keys at its end
/// and the record, unwalked.
///
/// # Errors
/// [`PadError`].
pub fn replayed_record(
    keys: &AccountKeys,
    record: &BackupKeyRecord,
    recovery_secret: &RecoverySecret,
) -> Result<(AccountKeys, BackupKeyRecord), PadError> {
    let fleet_key = FleetKey::generate()?;
    let next = keys.replaced()?;
    let by_code = stand_in_link(
        keys,
        &next,
        code_signer(record, keys, recovery_secret)?,
        &fleet_key,
    )?;
    let back = stand_in_link(
        &next,
        keys,
        ReplacementSigner::AccountKey(&next),
        &fleet_key,
    )?;
    let replayed = BackupKeyRecord {
        binding: record.binding.clone(),
        chain: vec![by_code.clone(), back, by_code],
    };
    Ok((next, replayed))
}

/// A record set up again over `record` (which is `keys`') whose chain
/// walks one of the code's earlier links again: the code replaces `keys`
/// (generation 1), that identity key replaces itself without the code, the
/// backup key is set up again for the last keys (generation 2), and the
/// new record's chain is a link back to `keys`, signed by the last identity
/// key, then the code's first link. No identity key repeats; only the
/// generation the code signed into its link tells the walk that the link
/// raised generation 1, not 3. What a holder of the identity keys of each
/// era (or a forger of them) could make. Returns the keys at its end (the
/// first link's) and the record, unwalked.
///
/// # Errors
/// [`PadError`].
pub fn replayed_after_set_up_again(
    keys: &AccountKeys,
    record: &BackupKeyRecord,
    recovery_secret: &RecoverySecret,
) -> Result<(AccountKeys, BackupKeyRecord), PadError> {
    let recovery = keys.recovery_public_key();
    let fleet_key = FleetKey::generate()?;
    let by_code_keys = keys.replaced()?;
    let by_code = stand_in_link(
        keys,
        &by_code_keys,
        code_signer(record, keys, recovery_secret)?,
        &fleet_key,
    )?;
    let without_code_keys = by_code_keys.replaced()?;
    let without_code = stand_in_link(
        &by_code_keys,
        &without_code_keys,
        ReplacementSigner::AccountKey(&by_code_keys),
        &fleet_key,
    )?;
    let walked = record
        .with_replacement(&by_code, &recovery)?
        .with_replacement(&without_code, &recovery)?;
    let again = BackupKeyRecord::set_up(recovery_secret, &without_code_keys, Some(&walked))?;
    let back = stand_in_link(
        &without_code_keys,
        keys,
        ReplacementSigner::AccountKey(&without_code_keys),
        &fleet_key,
    )?;
    let replayed = BackupKeyRecord {
        binding: again.binding,
        chain: vec![back, by_code],
    };
    Ok((by_code_keys, replayed))
}

/// The recovery key replacing `keys`, which `record` vouches for: one
/// generation past it.
fn code_signer<'a>(
    record: &BackupKeyRecord,
    keys: &AccountKeys,
    secret: &'a RecoverySecret,
) -> Result<ReplacementSigner<'a>, PadError> {
    Ok(ReplacementSigner::Recovery(CodeAuthority {
        secret,
        generation: BackupKeyRecord::code_link_generation(Some(record), keys)?,
    }))
}

/// `current` replaced by `next`, signed by `signer`: run by a fresh device
/// enrolled under `current`, naming the most survivors one can, between
/// stand-in documents.
fn stand_in_link(
    current: &AccountKeys,
    next: &AccountKeys,
    signer: ReplacementSigner<'_>,
    fleet_key: &FleetKey,
) -> Result<AccountReplacement, PadError> {
    // Endpoint and author ids are Ed25519 keys: the Ed25519 half of a fresh
    // signing key is one that is no device's.
    let stand_in_id = || -> Result<_, PadError> {
        Ok(ed25519_half(&DeviceKeys::generate()?.public_keys().signing))
    };
    let remover = DeviceEnrolment::sign(
        current,
        &EnrolmentRequest::sign(&DeviceKeys::generate()?, stand_in_id()?, stand_in_id()?),
    )
    .map_err(RecordError::from)?;
    let others = (1..MAX_SURVIVORS)
        .map(|_| -> Result<_, PadError> { Ok(DeviceKeys::generate()?.public_keys().device_id()) })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(AccountReplacement::sign(
        signer,
        &current.identity_public_key(),
        &current.recovery_public_key(),
        next,
        &STAND_IN_FROM_DOC,
        STAND_IN_EPOCH,
        fleet_key,
        &STAND_IN_TO_DOC,
        &remover,
        std::iter::once(remover.device_id()).chain(others),
    )?)
}
