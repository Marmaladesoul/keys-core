//! What a backup holds: the user's own vaults, each with what opens it, and
//! the account section that lets "Start again" rejoin the account.
//!
//! **Which vaults** ([`snapshot`]): the user's own, local and synced, each
//! with its `.kdbx` bytes, its keyfile and its password, so the recovery code
//! and the file give back everything of the user's with nothing to remember.
//! A vault shared in by a Person is left out entirely: it comes back by its
//! owner sharing again, and nothing of another person's is ever in the
//! user's backup, so a revoke leaves nothing of theirs behind.
//!
//! **Consistency.** A synced vault goes in at the epoch whose keyfile goes
//! beside it, which the account's index must have reached: the index names
//! the vault, at that epoch or later (a device that hasn't taken up a
//! re-key yet still writes the epoch it holds, file and keyfile together).
//! A synced vault without its keyfile (or with an empty one), or one the
//! index doesn't have, fails the write rather than ship a backup that won't
//! open; so does a vault given as local whose id the index has, since it
//! would come back as a local vault never re-keyed. A copy that no longer
//! syncs here is the client's to give an id of its own.
//!
//! **The account section** ([`BackupAccount`]): the fleet document, its key
//! and its write ticket, and the epoch the writer accepted, so a restore can
//! read the old document and replace the account's keys from it. The People
//! index is in the fleet document itself; the friendship documents' tickets
//! and pairwise keys, once they exist, go in [`PeopleSecrets`]. A backup
//! written before there is any account (standalone backups, set up with the
//! recovery code alone) has none: the section is optional, and a snapshot
//! taken against an empty index holds only local vaults.
//!
//! A vault's byte form, in the payload's vault list: its id, its kind (and a
//! synced vault's epoch), its name, its password and keyfile (each present
//! or not), then its `.kdbx` bytes.

use keys_pairing::FleetKey;
use zeroize::Zeroizing;

use crate::fleet::FleetVault;
use crate::fleet::record::{
    LENGTH_BYTES, Reader, RecordError, VAULT_ID_BYTES, VaultId, display_name, push_field,
};
use crate::fleet::successor::MAX_FLEET_TICKET_BYTES;
use crate::statement::DOC_ID_BYTES;
use crate::ticket::is_document_ticket;

use super::OpenError;

/// A long length prefix: a keyfile's or a `.kdbx` file's.
pub(super) const LONG_LENGTH_BYTES: usize = 4;
/// A vault's kind on the wire.
const KIND_LOCAL: u8 = 1;
const KIND_SYNCED: u8 = 2;
/// Whether an optional field follows.
const ABSENT: u8 = 0;
const PRESENT: u8 = 1;
/// A synced vault's epoch, a `u64`.
const EPOCH_BYTES: usize = 8;

/// Whether one of the user's own vaults syncs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultKind {
    /// On this device only.
    Local,
    /// Synced through the account, at this epoch: the keyfile beside it is
    /// that epoch's.
    Synced { epoch: u64 },
}

/// One of the user's own vaults in a backup, with what opens it. Wiped on
/// drop.
pub struct BackupVault {
    pub id: VaultId,
    /// The vault's name as the user sees it (a display name). The writer's
    /// word: a restore never builds a path from it unchecked.
    pub name: String,
    pub kind: VaultKind,
    /// The `.kdbx` file's bytes.
    pub kdbx: Zeroizing<Vec<u8>>,
    /// Its keyfile's bytes, if it has one. A synced vault always does.
    pub keyfile: Option<Zeroizing<Vec<u8>>>,
    /// Its master password, if it has one.
    pub password: Option<Zeroizing<String>>,
}

impl std::fmt::Debug for BackupVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackupVault")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// The secrets of the People index that live outside the fleet document:
/// the friendship documents' tickets and pairwise keys. People's friendship
/// documents aren't built yet, so it holds none, and a backup that holds
/// any is from a newer Keys.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PeopleSecrets {}

/// The account section: where the account's fleet document is and what
/// opens and writes it. Wiped on drop.
pub struct BackupAccount {
    /// The fleet document.
    pub fleet_doc: [u8; DOC_ID_BYTES],
    /// The fleet epoch the writer accepted: the document's.
    pub fleet_epoch: u64,
    pub fleet_key: FleetKey,
    /// The fleet document's write ticket.
    pub fleet_ticket: Zeroizing<Vec<u8>>,
    pub people: PeopleSecrets,
}

impl std::fmt::Debug for BackupAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackupAccount")
            .field("fleet_epoch", &self.fleet_epoch)
            .finish_non_exhaustive()
    }
}

/// Where a vault on the writing device came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultOrigin {
    /// The user's own.
    Own(VaultKind),
    /// Shared in by a Person: never in a backup.
    SharedIn,
}

/// A vault the writing device holds, as the client hands it over.
pub struct DeviceVault {
    pub id: VaultId,
    pub name: String,
    pub origin: VaultOrigin,
    pub kdbx: Zeroizing<Vec<u8>>,
    pub keyfile: Option<Zeroizing<Vec<u8>>>,
    pub password: Option<Zeroizing<String>>,
}

/// Why a snapshot of the device's vaults wasn't taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SnapshotRefused {
    /// A synced vault the account's index doesn't have.
    #[error("a synced vault the account doesn't index")]
    NotIndexed(VaultId),
    /// A synced vault at an epoch the account's index hasn't reached.
    #[error("a synced vault at an epoch the account hasn't reached")]
    AheadOfIndex(VaultId),
    /// A synced vault without its keyfile, or with an empty one.
    #[error("a synced vault without its keyfile")]
    NoKeyfile(VaultId),
    /// A vault given as local whose id the account's index has.
    #[error("a vault given as local that the account indexes")]
    LocalButIndexed(VaultId),
}

/// The vaults of a backup, from every vault the writing device holds, as
/// the account's vault index (`index`, a fleet read's vaults) stands: the
/// user's own, local and synced, and none shared in. See the module's notes.
///
/// # Errors
/// [`SnapshotRefused`]. Names and ids are the seal's to check.
pub fn snapshot(
    index: &[FleetVault],
    vaults: Vec<DeviceVault>,
) -> Result<Vec<BackupVault>, SnapshotRefused> {
    let mut own = Vec::with_capacity(vaults.len());
    for vault in vaults {
        let VaultOrigin::Own(kind) = vault.origin else {
            continue;
        };
        let indexed = index.iter().find(|indexed| indexed.vault_id == vault.id);
        match kind {
            VaultKind::Local if indexed.is_some() => {
                return Err(SnapshotRefused::LocalButIndexed(vault.id));
            }
            VaultKind::Local => {}
            VaultKind::Synced { epoch } => {
                let indexed = indexed.ok_or(SnapshotRefused::NotIndexed(vault.id))?;
                if epoch > indexed.epoch {
                    return Err(SnapshotRefused::AheadOfIndex(vault.id));
                }
                if !has_keyfile(kind, vault.keyfile.as_deref()) {
                    return Err(SnapshotRefused::NoKeyfile(vault.id));
                }
            }
        }
        own.push(BackupVault {
            id: vault.id,
            name: vault.name,
            kind,
            kdbx: vault.kdbx,
            keyfile: vault.keyfile,
            password: vault.password,
        });
    }
    Ok(own)
}

/// Whether a vault of `kind` carries the keyfile it must: a synced vault
/// always has one, never empty.
fn has_keyfile(kind: VaultKind, keyfile: Option<&Vec<u8>>) -> bool {
    match kind {
        VaultKind::Local => true,
        VaultKind::Synced { .. } => keyfile.is_some_and(|keyfile| !keyfile.is_empty()),
    }
}

// ─── byte forms ─────────────────────────────────────────────────────────────

/// Why a vault or the account section can't be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Unwritable;

/// The account section's byte form, if there is one, appended to `out`:
/// whether it is present, then its fields.
pub(super) fn encode_account(
    out: &mut Vec<u8>,
    account: Option<&BackupAccount>,
) -> Result<(), Unwritable> {
    let Some(account) = account else {
        out.push(ABSENT);
        return Ok(());
    };
    out.push(PRESENT);
    if !is_document_ticket(&account.fleet_ticket, MAX_FLEET_TICKET_BYTES) {
        return Err(Unwritable);
    }
    out.extend_from_slice(&account.fleet_doc);
    out.extend_from_slice(&account.fleet_epoch.to_be_bytes());
    push_field(out, &account.fleet_key.to_stored());
    push_field(out, &account.fleet_ticket);
    // No friendships yet: see [`PeopleSecrets`].
    out.extend_from_slice(&0u16.to_be_bytes());
    Ok(())
}

/// The account section's length in bytes, for sizing a payload.
pub(super) fn account_len(account: Option<&BackupAccount>) -> usize {
    1 + account.map_or(0, |account| {
        DOC_ID_BYTES
            + EPOCH_BYTES
            + LENGTH_BYTES
            + keys_pairing::fleet_key::FLEET_KEY_STORED_BYTES
            + LENGTH_BYTES
            + account.fleet_ticket.len()
            + LENGTH_BYTES
    })
}

pub(super) fn read_account(reader: &mut Reader<'_>) -> Result<Option<BackupAccount>, OpenError> {
    if !present(reader)? {
        return Ok(None);
    }
    let malformed = |_: RecordError| OpenError::Malformed;
    let fleet_doc = reader.array().map_err(malformed)?;
    let fleet_epoch = u64::from_be_bytes(reader.array().map_err(malformed)?);
    let fleet_key = FleetKey::from_stored(reader.field().map_err(malformed)?)
        .map_err(|_| OpenError::Malformed)?;
    let fleet_ticket = reader.field().map_err(malformed)?;
    if !is_document_ticket(fleet_ticket, MAX_FLEET_TICKET_BYTES) {
        return Err(OpenError::Malformed);
    }
    let friendships = u16::from_be_bytes(reader.array().map_err(malformed)?);
    if friendships != 0 {
        // Friendships are a newer Keys's: this build can't restore them.
        return Err(OpenError::NewerFormat);
    }
    Ok(Some(BackupAccount {
        fleet_doc,
        fleet_epoch,
        fleet_key,
        fleet_ticket: Zeroizing::new(fleet_ticket.to_vec()),
        people: PeopleSecrets {},
    }))
}

/// A vault's byte form's length, for sizing a payload.
pub(super) fn vault_len(vault: &BackupVault) -> usize {
    VAULT_ID_BYTES
        + 1
        + EPOCH_BYTES
        + LENGTH_BYTES
        + vault.name.len()
        + 1
        + LENGTH_BYTES
        + vault.password.as_ref().map_or(0, |password| password.len())
        + 1
        + LONG_LENGTH_BYTES
        + vault.keyfile.as_ref().map_or(0, |keyfile| keyfile.len())
        + LONG_LENGTH_BYTES
        + vault.kdbx.len()
}

/// A vault's byte form, appended to `out`.
pub(super) fn encode_vault(out: &mut Vec<u8>, vault: &BackupVault) -> Result<(), Unwritable> {
    let name = display_name(&vault.name).map_err(|_| Unwritable)?;
    if !has_keyfile(vault.kind, vault.keyfile.as_deref()) {
        return Err(Unwritable);
    }
    out.extend_from_slice(&vault.id);
    match vault.kind {
        VaultKind::Local => out.push(KIND_LOCAL),
        VaultKind::Synced { epoch } => {
            out.push(KIND_SYNCED);
            out.extend_from_slice(&epoch.to_be_bytes());
        }
    }
    push_field(out, name);
    match &vault.password {
        None => out.push(ABSENT),
        Some(password) => {
            if password.len() > usize::from(u16::MAX) {
                return Err(Unwritable);
            }
            out.push(PRESENT);
            push_field(out, password.as_bytes());
        }
    }
    match &vault.keyfile {
        None => out.push(ABSENT),
        Some(keyfile) => {
            out.push(PRESENT);
            push_long(out, keyfile)?;
        }
    }
    push_long(out, &vault.kdbx)
}

fn push_long(out: &mut Vec<u8>, field: &[u8]) -> Result<(), Unwritable> {
    let length = u32::try_from(field.len()).map_err(|_| Unwritable)?;
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(field);
    Ok(())
}

pub(super) fn read_vault(reader: &mut Reader<'_>) -> Result<BackupVault, OpenError> {
    let malformed = |_: RecordError| OpenError::Malformed;
    let id: VaultId = reader.array().map_err(malformed)?;
    let kind = match reader.array::<1>().map_err(malformed)? {
        [KIND_LOCAL] => VaultKind::Local,
        [KIND_SYNCED] => VaultKind::Synced {
            epoch: u64::from_be_bytes(reader.array().map_err(malformed)?),
        },
        _ => return Err(OpenError::Malformed),
    };
    let name = std::str::from_utf8(reader.field().map_err(malformed)?)
        .map_err(|_| OpenError::Malformed)?;
    display_name(name).map_err(|_| OpenError::Malformed)?;
    let password = if present(reader)? {
        Some(Zeroizing::new(
            std::str::from_utf8(reader.field().map_err(malformed)?)
                .map_err(|_| OpenError::Malformed)?
                .to_owned(),
        ))
    } else {
        None
    };
    let keyfile = if present(reader)? {
        Some(read_long(reader)?)
    } else {
        None
    };
    if !has_keyfile(kind, keyfile.as_deref()) {
        return Err(OpenError::Malformed);
    }
    Ok(BackupVault {
        id,
        name: name.to_owned(),
        kind,
        kdbx: read_long(reader)?,
        keyfile,
        password,
    })
}

fn present(reader: &mut Reader<'_>) -> Result<bool, OpenError> {
    match reader.array::<1>().map_err(|_| OpenError::Malformed)? {
        [ABSENT] => Ok(false),
        [PRESENT] => Ok(true),
        _ => Err(OpenError::Malformed),
    }
}

fn read_long(reader: &mut Reader<'_>) -> Result<Zeroizing<Vec<u8>>, OpenError> {
    let malformed = |_: RecordError| OpenError::Malformed;
    let length = u32::from_be_bytes(reader.array().map_err(malformed)?);
    let bytes = reader
        .take(usize::try_from(length).map_err(|_| OpenError::Malformed)?)
        .map_err(malformed)?;
    Ok(Zeroizing::new(bytes.to_vec()))
}
