//! The disaster-recovery backup: one file that gives back an account's
//! vaults when every device is gone, opened with nothing but the recovery
//! code.
//!
//! **Who can write one, who can read one.** A backup is sealed to the
//! account's backup public key ([`keys_pairing::backup`]), which every device
//! holds, so any device writes one at any time without the code; only the
//! typed code derives the private key that opens it.
//!
//! **Who wrote it.** HPKE's base mode doesn't say who sealed a file, and
//! anyone holding the backup public key could seal one. So the writing
//! device signs the file with the account identity key, and the file carries
//! the chain that links that key to the recovery key: the recovery-signed
//! [`BackupKeyBinding`] (which names the identity key of when it was
//! signed), then each replacement of the account's keys since
//! ([`AccountReplacement`]), each authorised under the key before it. Open
//! checks the chain against the typed code, and refuses a file whose writer
//! it doesn't reach ([`OpenError::WriterNotVouched`]). A link the identity
//! key signed (Lost or Stolen run without the code) is a link the code
//! didn't vouch for: [`OpenedBackup::vouched_by_code`] says so.
//!
//! **Which backup to restore** ([`choose`]): the highest generation: the
//! binding's signed generation, raised by each recovery-signed link after
//! it to the generation that link signed. Only the code raises it, so a
//! lost device's files, whatever date they claim, rank below every file
//! written after the code replaced the account's keys or set the backup key
//! up again. Each of the code's links signs the generation it raises the
//! account to, and the walk takes one only above the generation before it:
//! so a binding set up again, which already counts the code's earlier
//! links, can't count one of them again by chaining back to an earlier
//! identity key, whoever holds or forges the identity keys of each era, and
//! every generation a chain reaches is one the code signed. Files of that
//! generation by one writer: the latest. By more than one: a lost device
//! holding the same keys could have written any of them, so the code can't
//! tell them apart, and the user chooses.
//!
//! A replacement signs one past the generation of the device that runs it,
//! which is the account's unless the backup key was set up again on another
//! device alone. If that was the lost device, its files rank level with or
//! above the new ones until the code sets the backup key up again past
//! them.
//!
//! **The account record** ([`BackupKeyRecord`]) is that binding and chain, as
//! a device keeps it beside the account keys and as a pairing bundle hands
//! it on. The backup public key is in it and in no file's clear text, and
//! never goes to People. A device carries it past each replacement of the
//! account's keys ([`BackupKeyRecord::with_replacement`]), and sets it up
//! again from the code over the one it has ([`BackupKeyRecord::set_up`]),
//! one generation on.
//!
//! **The file**: a header in the clear, then the sealed chunks.
//!
//! | Field | Bytes | |
//! |---|---|---|
//! | Magic `KEYSBKUP` | 8 | |
//! | Format version | 2 | [`FORMAT_VERSION`] (2); a later one is refused as newer, an earlier one as an unknown suite (format 1 carried only suite 1, X25519 alone, which is deleted) |
//! | Suite id | 2 | [`BackupSuite`]: 2, HPKE base mode with X-Wing; suite 1 is refused |
//! | Code check salt, tag | 16 + 16 | [`keys_pairing::backup::code_check`] |
//! | HPKE encapsulated key | 1,120 | an X-Wing ciphertext, fresh per file |
//! | Chunk size | 4 | [`CHUNK_BYTES`] |
//!
//! HPKE's `info` is a label and the header without the encapsulated key
//! (which HPKE binds itself); every chunk's associated data is the whole
//! header. The plaintext is the payload followed by the writer's signature,
//! cut into [`CHUNK_BYTES`] chunks, each sealed as STREAM says.
//!
//! **The payload**, length-prefixed, big-endian: the payload version, when
//! it was written (Unix seconds, the writer's clock), the writing device's
//! id and name, the writer's [`BackupKeyRecord`] (under a 4-byte length,
//! with room for larger post-quantum signatures), the account section, then
//! the vaults ([`contents`] has what goes in, and their byte forms). The
//! device id and name are the writer's claim, not proven: anyone holding
//! the account's keys names whichever device it likes. The signature is the account
//! identity key's [`SignedStatement::Backup`] over the header and the
//! payload's SHA-256.

use keys_pairing::backup::{
    BINDING_BYTES, BackupKeyBinding, BackupSealError, BackupSuite, BindingError, CHUNK_TAG_BYTES,
    CODE_CHECK_SALT_BYTES, CODE_CHECK_TAG_BYTES, ENCAPPED_KEY_BYTES, PayloadKey, code_check,
    code_checks_match, seal_to,
};
use keys_pairing::hybrid::KEY_ID_BYTES;
use keys_pairing::keys::{RECOVERY_PUBLIC_KEY_BYTES, SIGNATURE_BYTES, SIGNING_PUBLIC_KEY_BYTES};
use keys_pairing::{AccountKeys, RecoverySecret, SignedStatement};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::fleet::record::{
    DeviceId, LENGTH_BYTES, LONG_LENGTH_BYTES, Reader, RecordError, VaultId, display_name,
    push_field, push_long_field,
};
use crate::fleet::replacement::MAX_REPLACEMENT_BYTES;
use crate::fleet::replacement::{AccountReplacement, ReplacementAuthority};

#[cfg(any(test, feature = "adversarial"))]
pub mod adversarial;
pub mod contents;

pub use contents::{
    BackupAccount, BackupVault, DeviceVault, PeopleSecrets, SnapshotRefused, VaultKind,
    VaultOrigin, snapshot,
};
use contents::{account_len, encode_account, encode_vault, read_account, read_vault, vault_len};

/// The first bytes of every backup.
pub const MAGIC: &[u8; 8] = b"KEYSBKUP";
/// The file format this build writes and reads.
pub const FORMAT_VERSION: u16 = 2;
/// The format that carried only suite 1 (X25519 alone, a 32-byte
/// encapsulated key), which is deleted: refused as an unknown suite.
const SUITE_1_FORMAT_VERSION: u16 = 1;
/// The payload format this build writes and reads. Payload 1 carried the
/// record under a 2-byte length, payload 2 a record whose binding the
/// recovery key signed with Ed25519, payload 3 a record whose code links
/// signed no generation, payload 4 a writer named by its signing key and a
/// record of version 4, payload 5 Ed25519 identity and device keys and
/// signatures; none is read, and a later build's file reads as newer.
pub const PAYLOAD_VERSION: u16 = 6;
/// The payload whose record's binding the recovery key signed with
/// Ed25519. Refused as a suite this build doesn't know, as suite 1 is: no
/// reader is kept, but it isn't damage.
const ED25519_RECOVERY_PAYLOAD_VERSION: u16 = 2;
/// The payload whose record's code links signed no generation: refused as
/// payload 2 is.
const UNSIGNED_GENERATION_PAYLOAD_VERSION: u16 = 3;
/// The payload that named its writer by signing key: refused as payload 2
/// is.
const SIGNING_KEY_WRITER_PAYLOAD_VERSION: u16 = 4;
/// The payload whose account section and signatures were Ed25519 alone:
/// refused as payload 2 is.
const ED25519_IDENTITY_PAYLOAD_VERSION: u16 = 5;
/// The plaintext in each chunk but the last. Each chunk is sealed and opened
/// on its own; slice 1 still holds the whole payload and file in memory on
/// both sides, so streaming is for the client slices to add.
pub const CHUNK_BYTES: u32 = 1 << 20;
/// A sealed chunk's length, the last one aside.
pub const SEALED_CHUNK_BYTES: usize = CHUNK_BYTES as usize + CHUNK_TAG_BYTES;
/// The header's length.
pub const HEADER_BYTES: usize = MAGIC.len()
    + VERSION_BYTES
    + SUITE_BYTES
    + CODE_CHECK_SALT_BYTES
    + CODE_CHECK_TAG_BYTES
    + ENCAPPED_KEY_BYTES
    + CHUNK_SIZE_BYTES;
/// The most account replacements a record carries. Each is a Lost or
/// Stolen, so an honest account makes a handful in its life; the cap is a
/// bound on what a reader walks and holds, and on how far a lost device
/// holding the account's keys can pad a chain with links the identity key
/// signs (a restore sets the backup key up afresh rather than carrying such
/// a chain on). It isn't set by a length field: the record travels under a
/// 4-byte length in a file and in a pairing bundle. With the recovery key's
/// SLH-DSA signature on every link and composite identity keys and
/// signatures, the longest record is 378,103 bytes, past what a 2-byte
/// length holds.
pub const MAX_CHAIN_LINKS: usize = 14;
/// The longest a record's byte form can be: longer is refused as it is read.
pub const MAX_RECORD_BYTES: usize =
    1 + BINDING_BYTES + LENGTH_BYTES + MAX_CHAIN_LINKS * (LENGTH_BYTES + MAX_REPLACEMENT_BYTES);
const _: () = assert!(
    MAX_RECORD_BYTES <= u32::MAX as usize,
    "a record fits a 4-byte length"
);

const VERSION_BYTES: usize = 2;
const SUITE_BYTES: usize = keys_pairing::backup::SUITE_BYTES;
const CHUNK_SIZE_BYTES: usize = 4;
/// Where the encapsulated key sits in the header.
const ENC_AT: usize =
    MAGIC.len() + VERSION_BYTES + SUITE_BYTES + CODE_CHECK_SALT_BYTES + CODE_CHECK_TAG_BYTES;
/// Labels HPKE's `info`, so it reads as nothing else.
const HPKE_INFO_LABEL: &[u8] = b"keys backup";
/// The version of a [`BackupKeyRecord`]'s byte form. Version 1 held an
/// X25519 binding, version 2 one the recovery key signed with Ed25519,
/// version 3 code links that signed no generation, version 4 links that
/// named their survivors by signing key, version 5 Ed25519 identity keys
/// and signatures; none is read.
const RECORD_VERSION: u8 = 6;
/// The generation of an account's first backup key.
pub(crate) const FIRST_GENERATION: u32 = 0;
/// The version of the fields a writer signs.
const SIGNED_FIELDS_VERSION: u8 = 1;
/// When a payload was written: Unix seconds, a `u64`.
const WRITTEN_AT_BYTES: usize = 8;
/// A payload's fixed fields: version, time, device id, the name's short
/// length, the record's long one and the vault count.
const PAYLOAD_FIXED_BYTES: usize =
    VERSION_BYTES + WRITTEN_AT_BYTES + KEY_ID_BYTES + LENGTH_BYTES + 2 * LONG_LENGTH_BYTES;

// ─── the account record ─────────────────────────────────────────────────────

/// Why a backup key record was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BackupKeyError {
    /// Not a record's byte form.
    #[error("not a backup key record")]
    Malformed,
    /// The recovery code given isn't the account's.
    #[error("the recovery code isn't this account's")]
    NotTheRecoveryKey,
    /// The binding isn't the account's recovery key's, or a link of the
    /// chain isn't authorised under the key before it, or the chain doesn't
    /// end at the account's identity key.
    #[error("the backup key isn't vouched for by this account's recovery key")]
    NotVouched,
    /// More than [`MAX_CHAIN_LINKS`] replacements.
    #[error("the backup key record's chain is too long")]
    ChainTooLong,
    /// The recovery key replaced the account's keys from where this
    /// record's chain ends, but at a generation no higher than this
    /// record's: the backup key was set up again on this device apart from
    /// the one the replacement was signed from. Or it replaced them from an
    /// earlier point of the chain, and carrying past it would lower the
    /// generation: the record already carried past a higher one. Either
    /// way, set the backup key up again from the recovery code.
    #[error(
        "the backup key is out of step with the replacement: set it up again from the recovery code"
    )]
    OutOfStep,
    /// The system random source failed while the recovery key signed:
    /// nothing was made.
    #[error("the system random source failed")]
    Random,
}

/// Where a record's chain leads, checked under a recovery key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chain {
    /// The identity key at its end: the only one that writes under it.
    pub writer: [u8; SIGNING_PUBLIC_KEY_BYTES],
    /// The replacements walked.
    pub links: u32,
    /// Of those, the ones the recovery key signed.
    pub recovery_links: u32,
    /// The binding's generation, raised by each of the
    /// [`Self::recovery_links`] to the generation it signed: only the code
    /// raises it.
    pub generation: u32,
}

/// The account's backup public key as a device keeps it: the
/// recovery-signed binding and each replacement of the account's keys since.
/// Set up while the recovery code is in hand (account creation, or the code
/// typed once), and replaced only with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupKeyRecord {
    binding: BackupKeyBinding,
    chain: Vec<AccountReplacement>,
}

/// The record that starts at a binding: the one the account's fleet document
/// carries to the devices that follow it to a new recovery code
/// ([`FleetRecord::BackupKey`](crate::fleet::FleetRecord::BackupKey)).
impl From<BackupKeyBinding> for BackupKeyRecord {
    fn from(binding: BackupKeyBinding) -> Self {
        Self {
            binding,
            chain: Vec::new(),
        }
    }
}

impl BackupKeyRecord {
    /// The record for `account`, from its recovery code. The code is checked
    /// against the account's recovery public key before anything is signed.
    /// Set up over the `previous` record the device holds, it is one
    /// generation past it, so it outranks every file written under that one
    /// (a lost device's among them); with none, it is generation 0.
    ///
    /// # Errors
    /// [`BackupKeyError::NotTheRecoveryKey`]; [`BackupKeyError::NotVouched`]
    /// if `previous` isn't this account's; [`BackupKeyError::ChainTooLong`]
    /// if its generation can't go higher.
    pub fn set_up(
        secret: &RecoverySecret,
        account: &AccountKeys,
        previous: Option<&Self>,
    ) -> Result<Self, BackupKeyError> {
        let recovery = account.recovery_public_key();
        if secret.public_key() != recovery {
            return Err(BackupKeyError::NotTheRecoveryKey);
        }
        let generation = match previous {
            None => FIRST_GENERATION,
            Some(previous) => previous
                .chain(&recovery)?
                .generation
                .checked_add(1)
                .ok_or(BackupKeyError::ChainTooLong)?,
        };
        let binding = BackupKeyBinding::sign(
            secret,
            &account.identity_public_key(),
            &recovery,
            generation,
        )
        .map_err(|error| match error {
            BindingError::NotTheRecoveryKey => BackupKeyError::NotTheRecoveryKey,
            BindingError::Malformed => BackupKeyError::Malformed,
            BindingError::Random => BackupKeyError::Random,
        })?;
        Ok(binding.into())
    }

    /// This record carried past `replacement` of the account's keys, which
    /// must be authorised, under `recovery`, from the identity key the
    /// chain ends at now, and must not lead back to an identity key the
    /// chain has already passed.
    ///
    /// # Errors
    /// [`BackupKeyError::NotVouched`] if this record or the replacement
    /// isn't, [`BackupKeyError::ChainTooLong`].
    pub fn with_replacement(
        &self,
        replacement: &AccountReplacement,
        recovery: &[u8; RECOVERY_PUBLIC_KEY_BYTES],
    ) -> Result<Self, BackupKeyError> {
        self.chain(recovery)?;
        if self.chain.len() >= MAX_CHAIN_LINKS {
            return Err(BackupKeyError::ChainTooLong);
        }
        let mut extended = self.clone();
        extended.chain.push(replacement.clone());
        extended.chain(recovery)?;
        Ok(extended)
    }

    /// The backup generation a replacement the recovery key signs raises the
    /// account to, run by a device holding `record` for `account`, the keys
    /// being replaced: one past its generation, or with none, one past where
    /// a first set-up puts it (an account without a backup key never walks
    /// the link; a device of an account set up past that, but without the
    /// record, signs a generation the devices that hold one can't count, and
    /// they set theirs up again from the code). A record that doesn't vouch
    /// for `account` is refused rather than signed past: it may be behind
    /// the account's generation, and the device couldn't carry it past its
    /// own replacement; set it up again from the code first.
    ///
    /// # Errors
    /// [`BackupKeyError::NotVouched`] if `record` doesn't vouch for
    /// `account`; [`BackupKeyError::ChainTooLong`] if its generation can't
    /// go higher.
    pub fn code_link_generation(
        record: Option<&Self>,
        account: &AccountKeys,
    ) -> Result<u32, BackupKeyError> {
        let held = match record {
            Some(record) => {
                let chain = record.chain(&account.recovery_public_key())?;
                if chain.writer != account.identity_public_key() {
                    return Err(BackupKeyError::NotVouched);
                }
                chain.generation
            }
            None => FIRST_GENERATION,
        };
        held.checked_add(1).ok_or(BackupKeyError::ChainTooLong)
    }

    /// Walks the chain under the recovery key `recovery`.
    ///
    /// A recovery-signed link counts only at the generation it signed,
    /// which must be above the generation before it, and the chain then
    /// stands at that generation: so a link the binding already counts
    /// (signed before the backup key was set up again) can't be counted
    /// again, however the chain reaches it, and a record behind the
    /// account's generation (another device's backup key was set up again)
    /// catches up with the code's next link.
    ///
    /// Every replacement makes a fresh identity key, so an honest chain
    /// never passes the same identity key twice. One that does is refused
    /// too: a holder of both identity keys could otherwise pad a chain with
    /// a loop back that writes nothing new.
    ///
    /// # Errors
    /// [`BackupKeyError::NotVouched`] if the binding isn't `recovery`'s, a
    /// link isn't authorised or changes the recovery key, a recovery-signed
    /// link signed a generation no higher than the chain's before it, or a
    /// link returns to an identity key the chain has already passed.
    pub fn chain(
        &self,
        recovery: &[u8; RECOVERY_PUBLIC_KEY_BYTES],
    ) -> Result<Chain, BackupKeyError> {
        if !self.binding.is_signed_by(recovery) {
            return Err(BackupKeyError::NotVouched);
        }
        let mut chain = Chain {
            writer: self.binding.identity(),
            links: 0,
            recovery_links: 0,
            generation: self.binding.generation(),
        };
        let mut passed = vec![chain.writer];
        for link in &self.chain {
            // Under a changed recovery key the backup key starts again: a
            // change is no link of a chain.
            if link.new_recovery().is_some()
                || !link.is_authorised(&chain.writer, recovery)
                || passed.contains(&link.identity())
            {
                return Err(BackupKeyError::NotVouched);
            }
            passed.push(link.identity());
            chain.writer = link.identity();
            chain.links += 1;
            if let Some(raised) = link.generation() {
                if raised <= chain.generation {
                    return Err(BackupKeyError::NotVouched);
                }
                chain.recovery_links += 1;
                chain.generation = raised;
            }
        }
        Ok(chain)
    }

    /// Whether this record vouches for `account` as a writer: its chain,
    /// under the account's recovery key, ends at the account's identity key.
    #[must_use]
    pub fn vouches_for(&self, account: &AccountKeys) -> bool {
        self.chain(&account.recovery_public_key())
            .is_ok_and(|chain| chain.writer == account.identity_public_key())
    }

    /// Whether the recovery key signed the last replacement that led to
    /// `account`'s keys, so whoever ran it had the code and chose which
    /// devices stay. `false` where a device's own keys signed it, which a lost
    /// one could have, and where this record can't tell: it doesn't vouch for
    /// `account`, or was set up since.
    #[must_use]
    pub fn replaced_by_code(&self, account: &AccountKeys) -> bool {
        self.vouches_for(account)
            && self
                .chain
                .last()
                .is_some_and(|link| link.generation().is_some())
    }

    /// This record carried past `replacement` of the account's keys: the
    /// record itself if its chain already holds it (by what its authority
    /// signed, not its signature's bytes, which a hedged signer makes anew
    /// each time: [`AccountReplacement::is_same_as`]) and `replacement`'s
    /// own signature holds there, so carrying it again is harmless; otherwise `replacement` appended to the longest prefix of
    /// the chain whose end it is authorised from. A device that carried past
    /// one replacement and then follows another from the same document that
    /// outranks it (the old identity key's twin, or a recovery-signed one)
    /// drops the links it no longer follows. A replacement may drop only
    /// links of no higher authority than its own (so only a recovery-signed
    /// one drops a recovery-signed link), and never so as to lower the
    /// record's generation.
    ///
    /// # Errors
    /// [`BackupKeyError::NotVouched`] if this record isn't `recovery`'s, or
    /// no prefix of its chain authorises `replacement` as allowed;
    /// [`BackupKeyError::OutOfStep`] if one does but `replacement` is the
    /// recovery key's at a generation no higher than that prefix's, or lower
    /// than this record's;
    /// [`BackupKeyError::ChainTooLong`].
    pub fn carried_past(
        &self,
        replacement: &AccountReplacement,
        recovery: &[u8; RECOVERY_PUBLIC_KEY_BYTES],
    ) -> Result<Self, BackupKeyError> {
        let generation = self.chain(recovery)?.generation;
        if let Some(held) = self
            .chain
            .iter()
            .position(|link| link.is_same_as(replacement))
        {
            let prefix = Self {
                binding: self.binding.clone(),
                chain: self.chain[..held].to_vec(),
            };
            if !replacement.is_authorised(&prefix.chain(recovery)?.writer, recovery) {
                return Err(BackupKeyError::NotVouched);
            }
            return Ok(self.clone());
        }
        let by_recovery = replacement.authority() == ReplacementAuthority::Recovery;
        for keep in (0..=self.chain.len()).rev() {
            let dropping_recovery = self
                .chain
                .get(keep)
                .is_some_and(|dropped| dropped.authority() == ReplacementAuthority::Recovery);
            if dropping_recovery && !by_recovery {
                break;
            }
            let prefix = Self {
                binding: self.binding.clone(),
                chain: self.chain[..keep].to_vec(),
            };
            let walked = prefix.chain(recovery)?;
            if !replacement.is_authorised(&walked.writer, recovery) {
                continue;
            }
            if replacement
                .generation()
                .is_some_and(|raised| raised <= walked.generation)
            {
                return Err(BackupKeyError::OutOfStep);
            }
            let carried = prefix.with_replacement(replacement, recovery)?;
            // Only the recovery key's gets here lower: an identity-signed
            // one never drops a link that raised the generation.
            if carried.chain(recovery)?.generation < generation {
                return Err(BackupKeyError::OutOfStep);
            }
            return Ok(carried);
        }
        Err(BackupKeyError::NotVouched)
    }

    /// The recovery-signed binding.
    #[must_use]
    pub fn binding(&self) -> &BackupKeyBinding {
        &self.binding
    }

    /// The byte form: `version ‖ binding ‖ link count ‖ (length ‖ link)…`.
    ///
    /// # Panics
    /// Never: a record's links were each read or encoded once already.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![RECORD_VERSION];
        out.extend_from_slice(&self.binding.to_bytes());
        let links = u16::try_from(self.chain.len()).expect("at most MAX_CHAIN_LINKS");
        out.extend_from_slice(&links.to_be_bytes());
        for link in &self.chain {
            let bytes = link.to_bytes().expect("a held replacement encodes");
            push_field(&mut out, &bytes);
        }
        out
    }

    /// Reads a byte form back. Only its form is checked here; the chain's
    /// signatures, by [`Self::chain`].
    ///
    /// # Errors
    /// [`BackupKeyError::Malformed`], [`BackupKeyError::ChainTooLong`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BackupKeyError> {
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(BackupKeyError::Malformed);
        }
        let mut reader = Reader(bytes);
        let record = Self::read(&mut reader)?;
        reader
            .finish()
            .map_err(|_: RecordError| BackupKeyError::Malformed)?;
        Ok(record)
    }

    fn read(reader: &mut Reader<'_>) -> Result<Self, BackupKeyError> {
        let malformed = |_: RecordError| BackupKeyError::Malformed;
        if reader.array::<1>().map_err(malformed)? != [RECORD_VERSION] {
            return Err(BackupKeyError::Malformed);
        }
        let binding =
            BackupKeyBinding::from_bytes(&reader.array::<BINDING_BYTES>().map_err(malformed)?)
                .map_err(|_| BackupKeyError::Malformed)?;
        let links = usize::from(u16::from_be_bytes(reader.array().map_err(malformed)?));
        if links > MAX_CHAIN_LINKS {
            return Err(BackupKeyError::ChainTooLong);
        }
        let mut identity = binding.identity();
        let mut chain = Vec::with_capacity(links);
        for _ in 0..links {
            let link_bytes = reader.field().map_err(malformed)?;
            if link_bytes.len() > MAX_REPLACEMENT_BYTES {
                return Err(BackupKeyError::Malformed);
            }
            let link = AccountReplacement::from_bytes(link_bytes, &identity)
                .map_err(|_| BackupKeyError::Malformed)?;
            identity = link.identity();
            chain.push(link);
        }
        Ok(Self { binding, chain })
    }
}

// ─── the file ───────────────────────────────────────────────────────────────

/// The device writing a backup.
#[derive(Clone, Copy)]
pub struct BackupWriter<'a> {
    /// The account's keys, whose identity key signs the file.
    pub account: &'a AccountKeys,
    /// The account's backup key record, which must vouch for `account`.
    pub record: &'a BackupKeyRecord,
    pub device_id: DeviceId,
    /// The device's name, as a display name (sanitised, not empty).
    pub device_name: &'a str,
    /// When it is written, in Unix seconds by the writer's clock.
    pub written_at: u64,
}

/// Why a backup wasn't sealed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SealError {
    /// The record doesn't vouch for the writer's keys
    /// ([`BackupKeyRecord::vouches_for`]): a backup written with it would
    /// never open as the account's.
    #[error("the backup key record doesn't vouch for this account's keys")]
    WriterNotVouched,
    /// The device name or a vault's name isn't a display name, a vault id is
    /// given twice, a synced vault has no keyfile, the account's fleet
    /// ticket isn't a document ticket, or there are more vaults, or a larger
    /// one, than the format counts.
    #[error("the backup can't be written as given")]
    Invalid,
    /// See [`BackupSealError`].
    #[error(transparent)]
    Seal(#[from] BackupSealError),
}

/// Seals a backup of `account`'s section (none before there is an account)
/// and `vaults` ([`snapshot`] takes them) by `writer`, to the backup key its record names. Every call is a
/// fresh encapsulation, so two files share nothing but the key they are
/// sealed to.
///
/// # Errors
/// [`SealError`].
pub fn seal(
    writer: &BackupWriter<'_>,
    account: Option<&BackupAccount>,
    vaults: &[BackupVault],
) -> Result<Vec<u8>, SealError> {
    if !writer.record.vouches_for(writer.account) {
        return Err(SealError::WriterNotVouched);
    }
    seal_payload(writer, account, vaults)
}

/// Seals a backup without checking its record vouches for the writer: the
/// file a holder of the backup public key could forge, for adversarial
/// tests to show that [`open`] refuses it. Never what a client calls.
///
/// # Errors
/// As [`seal`], never [`SealError::WriterNotVouched`].
#[cfg(feature = "adversarial")]
pub fn seal_unvouched(
    writer: &BackupWriter<'_>,
    account: Option<&BackupAccount>,
    vaults: &[BackupVault],
) -> Result<Vec<u8>, SealError> {
    seal_payload(writer, account, vaults)
}

fn seal_payload(
    writer: &BackupWriter<'_>,
    account: Option<&BackupAccount>,
    vaults: &[BackupVault],
) -> Result<Vec<u8>, SealError> {
    let payload = encode_payload(writer, account, vaults)?;
    let binding = writer.record.binding();
    let salt: [u8; CODE_CHECK_SALT_BYTES] =
        keys_pairing::random_id().map_err(|_| BackupSealError::Random)?;
    let mut header = Header {
        suite: binding.suite(),
        salt,
        check: code_check(binding.public_key(), &salt),
        enc: [0; ENCAPPED_KEY_BYTES],
    };
    let (enc, key) = seal_to(binding.public_key(), &header.hpke_info())?;
    header.enc = enc;
    let header = header.to_bytes();

    let signature = writer.account.sign_statement(
        SignedStatement::Backup,
        &[
            &[SIGNED_FIELDS_VERSION],
            &header,
            &Sha256::digest(&*payload),
        ],
    );
    let mut plaintext = payload;
    plaintext.extend_from_slice(&signature);

    let chunks = plaintext.chunks(CHUNK_BYTES as usize);
    let count = chunks.len();
    let mut file = Vec::with_capacity(HEADER_BYTES + plaintext.len() + count * CHUNK_TAG_BYTES);
    file.extend_from_slice(&header);
    for (index, chunk) in chunks.enumerate() {
        let index32 = u32::try_from(index).map_err(|_| BackupSealError::TooLarge)?;
        file.extend_from_slice(&key.seal_chunk(index32, index + 1 == count, &header, chunk)?);
    }
    Ok(file)
}

fn encode_payload(
    writer: &BackupWriter<'_>,
    account: Option<&BackupAccount>,
    vaults: &[BackupVault],
) -> Result<Zeroizing<Vec<u8>>, SealError> {
    let name = display_name(writer.device_name).map_err(|_| SealError::Invalid)?;
    let record = writer.record.to_bytes();
    let mut ids: Vec<&VaultId> = vaults.iter().map(|vault| &vault.id).collect();
    ids.sort_unstable();
    ids.dedup();
    if ids.len() != vaults.len() {
        return Err(SealError::Invalid);
    }
    let count = u32::try_from(vaults.len()).map_err(|_| SealError::Invalid)?;
    let vaults_bytes: usize = vaults.iter().map(vault_len).sum();
    let mut out = Zeroizing::new(Vec::with_capacity(
        PAYLOAD_FIXED_BYTES
            + name.len()
            + record.len()
            + account_len(account)
            + vaults_bytes
            + SIGNATURE_BYTES,
    ));
    out.extend_from_slice(&PAYLOAD_VERSION.to_be_bytes());
    out.extend_from_slice(&writer.written_at.to_be_bytes());
    out.extend_from_slice(writer.device_id.as_bytes());
    push_field(&mut out, name);
    push_long_field(&mut out, &record).map_err(|_| SealError::Invalid)?;
    encode_account(&mut out, account).map_err(|_| SealError::Invalid)?;
    out.extend_from_slice(&count.to_be_bytes());
    for vault in vaults {
        encode_vault(&mut out, vault).map_err(|_| SealError::Invalid)?;
    }
    // Sized exactly, the signature aside, so the plaintext never reallocates
    // and leaves a copy behind.
    debug_assert!(out.len() + SIGNATURE_BYTES <= out.capacity());
    Ok(out)
}

/// Why a backup didn't open. None of these carries anything of the code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OpenError {
    /// Not a Keys backup at all.
    #[error("not a Keys backup")]
    NotABackup,
    /// A format or payload version this build doesn't read.
    #[error("made by a newer Keys")]
    NewerFormat,
    /// A suite this build doesn't read.
    #[error("sealed in a way this Keys doesn't know")]
    UnknownSuite,
    /// The code isn't the one this backup was sealed to: another account's,
    /// or a file of another account. Told before anything is decrypted.
    #[error("this backup belongs to a different recovery code")]
    WrongCode,
    /// A chunk doesn't open: changed, dropped, repeated, reordered or cut
    /// short, or a header that isn't one this build writes.
    #[error("the backup is damaged")]
    Damaged,
    /// It opens, but its payload isn't one Keys writes.
    #[error("the backup isn't one Keys wrote")]
    Malformed,
    /// It opens, but the recovery key doesn't vouch for whoever signed it:
    /// its chain doesn't reach the writer, or the writer's signature fails.
    #[error("the backup's writer isn't vouched for by the recovery code")]
    WriterNotVouched,
}

/// What [`choose`] weighs of a backup that opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Standing {
    /// Its writer's [`Chain::generation`].
    pub generation: u32,
    /// The identity key that signed it.
    pub writer: [u8; SIGNING_PUBLIC_KEY_BYTES],
    /// When it says it was written, by the writer's clock.
    pub written_at: u64,
}

/// Which of several backups of one account to restore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Choice {
    /// This one: the latest of the highest generation, which one writer
    /// wrote all of.
    Preferred(usize),
    /// These, the highest generation, came from more than one writer: the
    /// code can't tell which a lost device wrote, so the user chooses.
    /// In the order given.
    Disagree(Vec<usize>),
}

/// Which of `backups` to restore, by their index, or `None` for none given.
/// See the module's notes.
#[must_use]
pub fn choose(backups: &[Standing]) -> Option<Choice> {
    let top = backups.iter().map(|backup| backup.generation).max()?;
    let candidates: Vec<usize> = (0..backups.len())
        .filter(|&index| backups[index].generation == top)
        .collect();
    let writer = backups[candidates[0]].writer;
    if candidates
        .iter()
        .any(|&index| backups[index].writer != writer)
    {
        return Some(Choice::Disagree(candidates));
    }
    candidates
        .into_iter()
        .max_by_key(|&index| backups[index].written_at)
        .map(Choice::Preferred)
}

/// A backup that opened under the recovery code, its writer vouched for.
#[derive(Debug)]
pub struct OpenedBackup {
    /// When it was written, by the writer's clock.
    pub written_at: u64,
    pub device_id: DeviceId,
    pub device_name: String,
    /// The writer's chain under the recovery key.
    pub chain: Chain,
    /// The writer's backup key record: what a restore sets the backup key
    /// up again over, or carries past its replacement of the account's
    /// keys, so the restored account keeps the generation it had.
    pub record: BackupKeyRecord,
    /// The account section: what a restore rejoins the account with; none
    /// if it was written before there was an account.
    pub account: Option<BackupAccount>,
    pub vaults: Vec<BackupVault>,
}

impl OpenedBackup {
    /// Whether every replacement between the recovery key's binding and the
    /// writer was signed by the recovery key. Otherwise one was signed by
    /// the identity key it replaced, which a lost device holds too.
    #[must_use]
    pub fn vouched_by_code(&self) -> bool {
        self.chain.links == self.chain.recovery_links
    }

    /// What [`choose`] weighs of it.
    #[must_use]
    pub fn standing(&self) -> Standing {
        Standing {
            generation: self.chain.generation,
            writer: self.chain.writer,
            written_at: self.written_at,
        }
    }
}

/// Opens a backup with the recovery code read back into `secret`: the
/// header, then the code check, then every chunk, then the writer and its
/// chain. Anything wrong refuses the whole file.
///
/// # Errors
/// [`OpenError`].
pub fn open(file: &[u8], secret: &RecoverySecret) -> Result<OpenedBackup, OpenError> {
    // The header is read field by field from the file, so a file too short
    // for this format's header is still refused by its magic, version and
    // suite first.
    let header = Header::read(file)?;
    let header_bytes: &[u8; HEADER_BYTES] = file.first_chunk().ok_or(OpenError::Damaged)?;
    let backup_key = secret.backup_key();
    let backup_public = backup_key.public_key();
    if !code_checks_match(&code_check(&backup_public, &header.salt), &header.check) {
        return Err(OpenError::WrongCode);
    }
    let key = backup_key.open(&header.enc, &header.hpke_info());
    let plaintext = open_chunks(&key, header_bytes, &file[HEADER_BYTES..])?;
    let (payload, signature) = plaintext
        .split_last_chunk::<SIGNATURE_BYTES>()
        .ok_or(OpenError::Malformed)?;
    let opened = decode_payload(payload, &secret.public_key())?;
    if *opened.record.binding().public_key() != backup_public
        || opened.record.binding().suite() != header.suite
    {
        return Err(OpenError::WriterNotVouched);
    }
    let signed = SignedStatement::Backup.verify(
        &opened.chain.writer,
        &[
            &[SIGNED_FIELDS_VERSION],
            header_bytes,
            &Sha256::digest(payload),
        ],
        signature,
    );
    if !signed {
        return Err(OpenError::WriterNotVouched);
    }
    Ok(opened)
}

/// Opens every chunk after the header, in order, the last as the last.
fn open_chunks(
    key: &PayloadKey,
    header: &[u8; HEADER_BYTES],
    body: &[u8],
) -> Result<Zeroizing<Vec<u8>>, OpenError> {
    let chunks = body.chunks(SEALED_CHUNK_BYTES);
    let count = chunks.len();
    if count == 0 {
        return Err(OpenError::Damaged);
    }
    let mut plaintext = Zeroizing::new(Vec::with_capacity(body.len()));
    for (index, chunk) in chunks.enumerate() {
        let index32 = u32::try_from(index).map_err(|_| OpenError::Damaged)?;
        let opened = key
            .open_chunk(index32, index + 1 == count, header, chunk)
            .ok_or(OpenError::Damaged)?;
        if opened.is_empty() {
            // A writer never seals an empty chunk.
            return Err(OpenError::Damaged);
        }
        plaintext.extend_from_slice(&opened);
    }
    Ok(plaintext)
}

/// Reads a payload's vault list, the rest of it after the account section:
/// the count, then each vault's byte form, ids distinct, nothing after. Public for the fuzz target, which can't reach it through a
/// payload without a record the fuzz input's recovery key signed.
///
/// # Errors
/// [`OpenError::Malformed`].
#[doc(hidden)]
pub fn read_vaults(bytes: &[u8]) -> Result<Vec<BackupVault>, OpenError> {
    let malformed = |_: RecordError| OpenError::Malformed;
    let mut reader = Reader(bytes);
    let count = u32::from_be_bytes(reader.array().map_err(malformed)?);
    let mut vaults = Vec::new();
    let mut ids = Vec::new();
    for _ in 0..count {
        let vault = read_vault(&mut reader)?;
        ids.push(vault.id);
        vaults.push(vault);
    }
    reader.finish().map_err(malformed)?;
    ids.sort_unstable();
    ids.dedup();
    if ids.len() != vaults.len() {
        return Err(OpenError::Malformed);
    }
    Ok(vaults)
}

/// Reads an account section on its own, nothing after it. Public for the
/// fuzz target, which can't reach it through a payload without a record
/// the fuzz input's recovery key signed.
///
/// # Errors
/// [`OpenError::Malformed`], [`OpenError::NewerFormat`].
#[doc(hidden)]
pub fn read_account_section(bytes: &[u8]) -> Result<Option<BackupAccount>, OpenError> {
    let mut reader = Reader(bytes);
    let account = read_account(&mut reader)?;
    reader
        .finish()
        .map_err(|_: RecordError| OpenError::Malformed)?;
    Ok(account)
}

/// Reads a payload as [`open`] does once every chunk has opened, its
/// writer's signature aside: for the fuzz target, which reaches the payload
/// without sealing one. A client opens a backup with [`open`].
///
/// # Errors
/// As [`open`], for the payload.
#[doc(hidden)]
pub fn read_payload(
    payload: &[u8],
    recovery: &[u8; RECOVERY_PUBLIC_KEY_BYTES],
) -> Result<OpenedBackup, OpenError> {
    decode_payload(payload, recovery)
}

fn decode_payload(
    payload: &[u8],
    recovery: &[u8; RECOVERY_PUBLIC_KEY_BYTES],
) -> Result<OpenedBackup, OpenError> {
    let malformed = |_: RecordError| OpenError::Malformed;
    let mut reader = Reader(payload);
    match u16::from_be_bytes(reader.array().map_err(malformed)?) {
        PAYLOAD_VERSION => {}
        newer if newer > PAYLOAD_VERSION => return Err(OpenError::NewerFormat),
        ED25519_RECOVERY_PAYLOAD_VERSION
        | UNSIGNED_GENERATION_PAYLOAD_VERSION
        | SIGNING_KEY_WRITER_PAYLOAD_VERSION
        | ED25519_IDENTITY_PAYLOAD_VERSION => {
            return Err(OpenError::UnknownSuite);
        }
        // No format-2 file was written with payload 1.
        _ => return Err(OpenError::Malformed),
    }
    let written_at = u64::from_be_bytes(reader.array().map_err(malformed)?);
    let device_id = reader.device_id().map_err(malformed)?;
    let device_name = std::str::from_utf8(reader.field().map_err(malformed)?)
        .map_err(|_| OpenError::Malformed)?;
    display_name(device_name).map_err(|_| OpenError::Malformed)?;
    let record = BackupKeyRecord::from_bytes(reader.long_field().map_err(malformed)?)
        .map_err(|_| OpenError::Malformed)?;
    let chain = record
        .chain(recovery)
        .map_err(|_| OpenError::WriterNotVouched)?;
    let account = read_account(&mut reader)?;
    let vaults = read_vaults(reader.rest())?;
    Ok(OpenedBackup {
        written_at,
        device_id,
        device_name: device_name.to_owned(),
        chain,
        record,
        account,
        vaults,
    })
}

/// A file's header, the encapsulated key aside from what HPKE's `info`
/// binds.
struct Header {
    suite: BackupSuite,
    salt: [u8; CODE_CHECK_SALT_BYTES],
    check: [u8; CODE_CHECK_TAG_BYTES],
    enc: [u8; ENCAPPED_KEY_BYTES],
}

impl Header {
    fn to_bytes(&self) -> [u8; HEADER_BYTES] {
        let mut out = [0; HEADER_BYTES];
        let mut at = 0;
        for field in [
            &MAGIC[..],
            &FORMAT_VERSION.to_be_bytes(),
            &self.suite.id().to_be_bytes(),
            &self.salt,
            &self.check,
            &self.enc,
            &CHUNK_BYTES.to_be_bytes(),
        ] {
            out[at..at + field.len()].copy_from_slice(field);
            at += field.len();
        }
        debug_assert_eq!(at, HEADER_BYTES);
        out
    }

    /// HPKE's `info`: a label and every header field but the encapsulated
    /// key, which HPKE derives from and binds itself.
    fn hpke_info(&self) -> Vec<u8> {
        let mut header = self.to_bytes();
        header[ENC_AT..ENC_AT + ENCAPPED_KEY_BYTES].fill(0);
        let mut info = HPKE_INFO_LABEL.to_vec();
        info.extend_from_slice(&header[..ENC_AT]);
        info.extend_from_slice(&header[ENC_AT + ENCAPPED_KEY_BYTES..]);
        info
    }

    /// The header at the start of `file`, which may run on past it.
    fn read(file: &[u8]) -> Result<Self, OpenError> {
        let Some(rest) = file.strip_prefix(MAGIC) else {
            return Err(OpenError::NotABackup);
        };
        let mut reader = Reader(rest);
        let damaged = |_: RecordError| OpenError::Damaged;
        match u16::from_be_bytes(reader.array().map_err(damaged)?) {
            FORMAT_VERSION => {}
            SUITE_1_FORMAT_VERSION => return Err(OpenError::UnknownSuite),
            newer if newer > FORMAT_VERSION => return Err(OpenError::NewerFormat),
            _ => return Err(OpenError::Damaged),
        }
        let suite = BackupSuite::from_id(u16::from_be_bytes(reader.array().map_err(damaged)?))
            .ok_or(OpenError::UnknownSuite)?;
        let salt = reader.array().map_err(damaged)?;
        let check = reader.array().map_err(damaged)?;
        let enc = reader.array().map_err(damaged)?;
        if u32::from_be_bytes(reader.array().map_err(damaged)?) != CHUNK_BYTES {
            return Err(OpenError::Damaged);
        }
        Ok(Self {
            suite,
            salt,
            check,
            enc,
        })
    }
}

#[cfg(test)]
mod tests;
