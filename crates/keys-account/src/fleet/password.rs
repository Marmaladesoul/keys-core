//! A vault's master password, sealed for the account's devices that have the
//! vault.
//!
//! **One record holds it** ([`VaultPassword`]), sealed under the epoch's
//! password key, which only the vault's members are given
//! ([`super::secrets`]). So every member reads the vault's password from the
//! fleet document once its app is unlocked, and nobody else can read it, test
//! a guess at it or write one: the vault's keyfile isn't enough, as it may be
//! held outside the vault.
//!
//! **The highest version that opens is the vault's password**
//! ([`super::FleetVault::open_password`]). Two of one version have different
//! change ids, and the higher wins, so every device picks the same one. One
//! that doesn't open, or whose writer isn't a current device, is ignored,
//! whatever version it claims.
//!
//! **Each device writes the version it has in its own word**, before its own
//! copy changes to it ([`super::password_change`]), so the password outlives
//! any one device's records and comes along as each device follows the
//! account to a new fleet document. At
//! a new epoch only the device that signs it writes the first version, before
//! the epoch: any other that finds none waits, as it may have missed a change.
//!
//! **A writer has two slots for a vault**, and writes an epoch's first
//! version into the one its present epoch's record isn't in: a re-key cut
//! short before its epoch then leaves the present password where it was.
//!
//! The byte form is `vault id ‖ document ‖ epoch ‖ slot ‖ version ‖ change
//! id ‖ sealed password`, fixed in length: the password is padded to
//! [`MAX_VAULT_PASSWORD_BYTES`], so the record doesn't show how long it is.

use keys_pairing::vault_seal::{PasswordKey, SEALED_PASSWORD_OVERHEAD_BYTES, VaultSealError};
use zeroize::Zeroizing;

use super::record::{
    DeviceId, EPOCH_BYTES, LENGTH_BYTES, Reader, RecordError, VAULT_ID_BYTES, VaultId,
};
use super::secrets::{EpochBinding, SealSecretsError};
use crate::statement::DOC_ID_BYTES;

/// The longest master password that travels, in bytes of UTF-8.
pub const MAX_VAULT_PASSWORD_BYTES: usize = 510;
/// The version an epoch starts at.
const FIRST_VERSION: u64 = 1;
const VERSION_BYTES: usize = 8;
/// Length of a change id.
pub const CHANGE_ID_BYTES: usize = 16;
/// A password as it is sealed: its length, then the password, zero-padded.
const PADDED_BYTES: usize = LENGTH_BYTES + MAX_VAULT_PASSWORD_BYTES;
const SEALED_BYTES: usize = PADDED_BYTES + SEALED_PASSWORD_OVERHEAD_BYTES;
/// Length of a password record.
pub(crate) const PASSWORD_RECORD_BYTES: usize = VAULT_ID_BYTES
    + DOC_ID_BYTES
    + EPOCH_BYTES
    + 1
    + VERSION_BYTES
    + CHANGE_ID_BYTES
    + SEALED_BYTES;

/// Labels what a sealed password binds, so it reads as nothing else.
const BINDING_LABEL: &[u8] = b"keys vault password binding";

/// One version of a vault's password at an epoch. Later ones order after
/// earlier ones; of two made at once, the higher change id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PasswordVersion {
    pub version: u64,
    /// Random, chosen by the device that made the change; the others copy it.
    pub change_id: [u8; CHANGE_ID_BYTES],
}

impl PasswordVersion {
    /// An epoch's first version.
    ///
    /// # Errors
    /// [`VaultSealError::Random`] if the system random source fails.
    pub fn first() -> Result<Self, VaultSealError> {
        Ok(Self {
            version: FIRST_VERSION,
            change_id: change_id()?,
        })
    }

    /// The version a change makes from this one. `None` past the last there
    /// is.
    ///
    /// # Errors
    /// [`SealSecretsError::Seal`] if the system random source fails.
    pub(super) fn next(&self) -> Result<Option<Self>, SealSecretsError> {
        let change_id = change_id()?;
        Ok(self
            .version
            .checked_add(1)
            .map(|version| Self { version, change_id }))
    }
}

fn change_id() -> Result<[u8; CHANGE_ID_BYTES], VaultSealError> {
    keys_pairing::random_id().map_err(|_| VaultSealError::Random)
}

/// Which of a writer's two slots for a vault a password record is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordSlot {
    A,
    B,
}

impl PasswordSlot {
    #[must_use]
    pub fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }

    const fn wire(self) -> u8 {
        match self {
            Self::A => 0,
            Self::B => 1,
        }
    }

    fn from_wire(byte: u8) -> Result<Self, RecordError> {
        [Self::A, Self::B]
            .into_iter()
            .find(|slot| slot.wire() == byte)
            .ok_or(RecordError::Malformed)
    }
}

/// A vault's password at one epoch, sealed by the device that wrote it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultPassword {
    epoch: EpochBinding,
    slot: PasswordSlot,
    version: PasswordVersion,
    sealed: [u8; SEALED_BYTES],
}

impl VaultPassword {
    /// `password`, version `version` of the vault's at `epoch`, sealed under
    /// the epoch's password key `key` by this device (`writer`).
    ///
    /// # Errors
    /// [`SealSecretsError::PasswordTooLong`] if it is longer than
    /// [`MAX_VAULT_PASSWORD_BYTES`] (it is never cut short),
    /// [`SealSecretsError::Seal`] if the system random source fails.
    ///
    /// # Panics
    /// Never: every password is sealed at one length, the record's.
    pub fn seal(
        writer: &DeviceId,
        epoch: &EpochBinding,
        slot: PasswordSlot,
        version: PasswordVersion,
        key: &PasswordKey,
        password: &[u8],
    ) -> Result<Self, SealSecretsError> {
        let padded = pad(password).ok_or(SealSecretsError::PasswordTooLong)?;
        let sealed = bound(writer, epoch, &version, |fields| key.seal(fields, &*padded))?;
        Ok(Self {
            epoch: *epoch,
            slot,
            version,
            sealed: sealed
                .try_into()
                .expect("a sealed password is its padded form plus the overhead"),
        })
    }

    /// The password, from the record `writer` signed. `None` unless it was
    /// sealed under `key` for exactly this vault, epoch, version and writer.
    #[must_use]
    pub fn open(&self, writer: &DeviceId, key: &PasswordKey) -> Option<Zeroizing<Vec<u8>>> {
        let padded = bound(writer, &self.epoch, &self.version, |fields| {
            key.open(fields, &self.sealed)
        })?;
        unpad(&padded)
    }

    /// Whether this record is for exactly `epoch`: its vault, document and
    /// number.
    #[must_use]
    pub fn is_at(&self, epoch: &EpochBinding) -> bool {
        self.epoch == *epoch
    }

    #[must_use]
    pub fn vault_id(&self) -> VaultId {
        self.epoch.vault_id
    }

    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.epoch.epoch
    }

    /// The version it says it is: true only if it opens.
    #[must_use]
    pub fn version(&self) -> PasswordVersion {
        self.version
    }

    #[must_use]
    pub fn slot(&self) -> PasswordSlot {
        self.slot
    }

    /// The record's subject within its kind: the vault, then the slot.
    pub(super) fn subject(&self) -> [u8; VAULT_ID_BYTES + 1] {
        let mut subject = [self.slot.wire(); VAULT_ID_BYTES + 1];
        subject[..VAULT_ID_BYTES].copy_from_slice(&self.epoch.vault_id);
        subject
    }

    pub(super) fn encode(&self, out: &mut Vec<u8>) {
        self.epoch.encode(out);
        out.push(self.slot.wire());
        out.extend_from_slice(&self.version.version.to_be_bytes());
        out.extend_from_slice(&self.version.change_id);
        out.extend_from_slice(&self.sealed);
    }

    pub(super) fn decode(reader: &mut Reader<'_>) -> Result<Self, RecordError> {
        let epoch = EpochBinding::decode(reader)?;
        let [slot] = reader.array()?;
        let password = Self {
            epoch,
            slot: PasswordSlot::from_wire(slot)?,
            version: PasswordVersion {
                version: reader.u64()?,
                change_id: reader.array()?,
            },
            sealed: reader.array()?,
        };
        reader.finish()?;
        Ok(password)
    }
}

/// What a sealed password binds, given to `f`: the label, the vault, the
/// epoch, its document, the version and the writer.
fn bound<R>(
    writer: &DeviceId,
    epoch: &EpochBinding,
    version: &PasswordVersion,
    f: impl FnOnce(&[&[u8]]) -> R,
) -> R {
    f(&[
        BINDING_LABEL,
        &epoch.vault_id,
        &epoch.epoch.to_be_bytes(),
        &epoch.doc_id,
        &version.version.to_be_bytes(),
        &version.change_id,
        writer.as_bytes(),
    ])
}

/// `password` as it is sealed. `None` if it is too long.
fn pad(password: &[u8]) -> Option<Zeroizing<[u8; PADDED_BYTES]>> {
    if password.len() > MAX_VAULT_PASSWORD_BYTES {
        return None;
    }
    let length = u16::try_from(password.len()).ok()?;
    let mut padded = Zeroizing::new([0; PADDED_BYTES]);
    padded[..LENGTH_BYTES].copy_from_slice(&length.to_be_bytes());
    padded[LENGTH_BYTES..LENGTH_BYTES + password.len()].copy_from_slice(password);
    Some(padded)
}

/// The password `padded` holds. `None` if it isn't [`pad`]'s form exactly.
fn unpad(padded: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let (length, rest) = padded.split_first_chunk::<LENGTH_BYTES>()?;
    let (password, padding) = rest.split_at_checked(usize::from(u16::from_be_bytes(*length)))?;
    (rest.len() == MAX_VAULT_PASSWORD_BYTES && padding.iter().all(|byte| *byte == 0))
        .then(|| Zeroizing::new(password.to_vec()))
}

#[cfg(test)]
mod tests {
    use keys_pairing::hybrid::KeyId;

    use super::*;

    const WRITER: DeviceId = KeyId::from_bytes([1; 32]);
    const PASSWORD: &[u8] = b"correct horse battery staple";

    fn epoch() -> EpochBinding {
        EpochBinding {
            vault_id: [2; VAULT_ID_BYTES],
            doc_id: [3; DOC_ID_BYTES],
            epoch: 4,
        }
    }

    fn version() -> PasswordVersion {
        PasswordVersion {
            version: 7,
            change_id: [5; CHANGE_ID_BYTES],
        }
    }

    fn sealed(key: &PasswordKey, password: &[u8]) -> VaultPassword {
        VaultPassword::seal(&WRITER, &epoch(), PasswordSlot::B, version(), key, password).unwrap()
    }

    #[test]
    fn a_password_opens_as_it_was_sealed_whatever_its_length() {
        let key = PasswordKey::mint().unwrap();
        for password in [
            &b""[..],
            PASSWORD,
            "p\u{e4}ssw\u{f6}rd \u{1f511}".as_bytes(),
            &[b'x'; MAX_VAULT_PASSWORD_BYTES],
        ] {
            let record = sealed(&key, password);
            assert_eq!(&**record.open(&WRITER, &key).unwrap(), password);
            let mut bytes = Vec::new();
            record.encode(&mut bytes);
            assert_eq!(bytes.len(), PASSWORD_RECORD_BYTES, "its length shows");
            assert_eq!(VaultPassword::decode(&mut Reader(&bytes)), Ok(record));
        }
    }

    #[test]
    fn a_password_too_long_is_refused_never_cut_short() {
        let key = PasswordKey::mint().unwrap();
        let refused = VaultPassword::seal(
            &WRITER,
            &epoch(),
            PasswordSlot::A,
            version(),
            &key,
            &[b'x'; MAX_VAULT_PASSWORD_BYTES + 1],
        );
        assert_eq!(refused, Err(SealSecretsError::PasswordTooLong));
    }

    #[test]
    fn a_password_opens_only_for_the_place_it_was_sealed_for() {
        let key = PasswordKey::mint().unwrap();
        let record = sealed(&key, PASSWORD);
        assert!(record.open(&KeyId::from_bytes([9; 32]), &key).is_none());
        assert!(
            record
                .open(&WRITER, &PasswordKey::mint().unwrap())
                .is_none()
        );
        let changes: [fn(&mut VaultPassword); 5] = [
            |r| r.epoch.vault_id[0] ^= 1,
            |r| r.epoch.doc_id[0] ^= 1,
            |r| r.epoch.epoch += 1,
            |r| r.version.version += 1,
            |r| r.version.change_id[0] ^= 1,
        ];
        for change in changes {
            let mut altered = record.clone();
            change(&mut altered);
            assert!(altered.open(&WRITER, &key).is_none());
        }
    }

    #[test]
    fn only_the_padded_form_exactly_is_read() {
        let padded = pad(PASSWORD).unwrap();
        assert_eq!(&**unpad(&*padded).unwrap(), PASSWORD);
        let mut in_the_padding = padded.clone();
        in_the_padding[PADDED_BYTES - 1] = 1;
        assert!(unpad(&*in_the_padding).is_none());
        let mut too_long = padded.clone();
        too_long[..LENGTH_BYTES].copy_from_slice(&u16::MAX.to_be_bytes());
        assert!(unpad(&*too_long).is_none());
        assert!(unpad(&padded[..PADDED_BYTES - 1]).is_none());
    }

    #[test]
    fn a_slot_byte_other_than_the_two_is_refused() {
        let mut bytes = Vec::new();
        sealed(&PasswordKey::mint().unwrap(), PASSWORD).encode(&mut bytes);
        bytes[VAULT_ID_BYTES + DOC_ID_BYTES + EPOCH_BYTES] = 2;
        assert_eq!(
            VaultPassword::decode(&mut Reader(&bytes)),
            Err(RecordError::Malformed)
        );
    }

    #[test]
    fn later_versions_order_after_earlier_whatever_their_change_ids() {
        let of = |version, id| PasswordVersion {
            version,
            change_id: [id; CHANGE_ID_BYTES],
        };
        assert!(of(2, 0) > of(1, 0xff));
        assert!(of(2, 1) > of(2, 0));
    }
}
