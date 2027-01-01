//! `backup-*`: the disaster-recovery backup driven through the `keys-ffi`
//! seam, against a device directory made by `account-create`.
//!
//! - `backup-setup`: the backup key of an account made without one, or set
//!   up again over the one the directory holds, from its recovery code
//!   typed once.
//! - `backup-write`: a backup of the device's vaults, each with its file,
//!   keyfile and password, written by the device in the directory from its
//!   stored fleet: the user's own vaults go in, a vault shared in by a
//!   Person is left out, and the account section goes beside them.
//! - `backup-restore`: a backup opened with the recovery code alone, its
//!   vaults (file, keyfile, password) and account section written into a
//!   fresh directory.
//! - `backup-choose`: which of several backups to restore.
//! - `backup-forge-writer`: a backup sealed to the account's backup key but
//!   signed by account keys its record doesn't vouch for. A hostile file,
//!   not a client capability, so it goes around the seam.
//! - `backup-pad-chain`: a backup by the account's keys replaced over and
//!   over, each replacement signed by the key it replaces, its record
//!   carried past each: the longest writer chain a lost device can make.
//!   Around the seam too.
//! - `backup-replay-chain`: a backup whose record walks the code's one link
//!   twice (the code's link, a link back signed by the new identity key,
//!   the code's link again), the chain a holder of both identity keys could
//!   make to count the code's link twice. With `--after-set-up-again`, a
//!   backup key set up again whose chain walks back to the first identity
//!   key and counts the code's first link again, repeating no identity key
//!   (what a holder of each era's identity keys could make). Around the
//!   seam.
//!
//! A vault is given as `name=kdbx:keyfile:password-file`. A local vault's,
//! and a shared-in vault's, id is the name's bytes, zero-padded to 16 (so
//! names are at most 16 bytes, and distinct); a synced vault is one of
//! keyhole's fixture vaults, by name, at the epoch the account's index
//! holds it.
//!
//! Output is one `what: detail` line per fact; a refusal is a
//! `refused: <what> <reason>` line and still exits 0. Codes, keyfiles,
//! passwords and vault bytes are never printed.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use keys_ffi::keys_iroh_sync::write_ticket_document;
use keys_ffi::{
    AccountKeysReplacement, BACKUP_HEADER_BYTES, BACKUP_SEALED_CHUNK_BYTES, BackupChoice,
    BackupFfiError, BackupKey, BackupVaultInput, BackupVaultKind, BackupVaultOrigin,
    FleetReadResult, PairingAccountKeys, PairingRecoverySecret, RecoveryCodeCheck, choose_backup,
    open_backup, read_recovery_code, set_up_backup_key, set_up_backup_key_again, write_backup,
};

use keys_account::fleet::DeviceId;

use crate::account::{ACCOUNT_FILE, describe_check, read, write_secret};
use crate::account_pair::{Device, FLEET_DOC_FILE, FLEET_KEY_FILE, Fleet, write_whole};
use crate::pairing::{hex, kebab};

/// The backup key's file in a device directory, beside the account's keys.
pub(crate) const BACKUP_KEY_FILE: &str = "backup.key";
/// Length of a vault id.
const VAULT_ID_BYTES: usize = 16;
/// What a restore writes beside each vault's `.kdbx`.
const KEYFILE_EXTENSION: &str = "keyfile";
const PASSWORD_EXTENSION: &str = "password";
/// What a restore writes of the account section.
const RESTORED_FLEET_KEY_FILE: &str = "account.fleet-key";
const RESTORED_FLEET_DOC_FILE: &str = "account.fleet-doc";

/// One `name=kdbx:keyfile:password-file`.
#[derive(Clone)]
pub struct VaultArg {
    name: String,
    kdbx: PathBuf,
    keyfile: PathBuf,
    password: PathBuf,
}

/// The vaults `backup-write` hands over, by where each came from.
pub struct VaultArgs<'a> {
    /// The user's own, on this device only.
    pub local: &'a [VaultArg],
    /// The user's own, synced: keyhole fixture vaults.
    pub synced: &'a [VaultArg],
    /// Shared in by a Person.
    pub shared_in: &'a [VaultArg],
}

/// A name keyhole writes as a vault's file stem: 1 to 16 bytes, no `/` or
/// NUL, not `.` or `..`.
fn is_vault_name(name: &str) -> bool {
    (1..=VAULT_ID_BYTES).contains(&name.len())
        && !name.contains(['/', '\0'])
        && name != "."
        && name != ".."
}

impl std::str::FromStr for VaultArg {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        const EXPECTED: &str = "expected name=kdbx:keyfile:password-file";
        let (name, paths) = text.split_once('=').ok_or(EXPECTED)?;
        let (rest, password) = paths.rsplit_once(':').ok_or(EXPECTED)?;
        let (kdbx, keyfile) = rest.rsplit_once(':').ok_or(EXPECTED)?;
        if !is_vault_name(name) {
            return Err(format!(
                "a vault name is 1 to {VAULT_ID_BYTES} bytes, no '/' or NUL, not '.' or '..'"
            ));
        }
        Ok(Self {
            name: name.to_owned(),
            kdbx: kdbx.into(),
            keyfile: keyfile.into(),
            password: password.into(),
        })
    }
}

/// The backup key of a new account, from the secret still in memory.
pub(crate) fn store_new(
    dir: &Path,
    secret: &PairingRecoverySecret,
    account: Arc<PairingAccountKeys>,
) -> Result<()> {
    let key = secret.backup_key(account)?;
    write_secret(dir, BACKUP_KEY_FILE, &key.stored_form())?;
    println!("backup-key: set");
    Ok(())
}

/// Stores `key`, the one a new recovery code starts again with, in `dir` in
/// place of the old code's.
pub(crate) fn renew(dir: &Path, who: &str, key: &BackupKey) -> Result<()> {
    write_whole(dir, BACKUP_KEY_FILE, &key.stored_form())?;
    println!("{who}: backup-key renewed");
    Ok(())
}

/// The backup key stored in `dir`, if it has one.
pub(crate) fn stored(dir: &Path) -> Result<Option<Arc<BackupKey>>> {
    if !dir.join(BACKUP_KEY_FILE).exists() {
        return Ok(None);
    }
    Ok(Some(BackupKey::from_stored(read(dir, BACKUP_KEY_FILE)?)?))
}

/// Locked or not, the backup key stored in `dir`, if any, is carried past
/// `replacement` of the account's keys, and vouches for the new keys once
/// they are taken up. One out of step with the code's
/// replacement stays as it is until the code sets it up again
/// (`backup-setup`).
pub(crate) fn carry(
    dir: &Path,
    who: &str,
    replacement: &AccountKeysReplacement,
    recovery: &[u8],
) -> Result<()> {
    let Some(key) = stored(dir)? else {
        return Ok(());
    };
    match replacement.carry_backup_key(key, recovery.to_vec()) {
        Ok(carried) => {
            write_whole(dir, BACKUP_KEY_FILE, &carried.stored_form())?;
            println!("{who}: backup-key carried");
        }
        Err(BackupFfiError::BackupKeyOutOfStep) => {
            println!("{who}: backup-key out-of-step");
        }
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

/// Keeps the backup key a pairing bundle carried, if it carried one.
pub(crate) fn store_received(dir: &Path, who: &str, key: Option<Arc<BackupKey>>) -> Result<()> {
    if let Some(key) = key {
        write_secret(dir, BACKUP_KEY_FILE, &key.stored_form())?;
        println!("{who}: backup-key received");
    }
    Ok(())
}

/// `backup-setup`: set up the backup key of the account in `dir` from the
/// code typed into `code_file`, over the one `dir` holds if it holds one.
pub fn setup(dir: &Path, code_file: &Path) -> Result<()> {
    let account = PairingAccountKeys::from_stored(read(dir, ACCOUNT_FILE)?)?;
    let typed = read_code(code_file)?;
    let check = account.check_recovery_code(typed.clone());
    if check != RecoveryCodeCheck::Valid {
        println!("refused: recovery-code {}", describe_check(check));
        return Ok(());
    }
    let set_up = match stored(dir)? {
        None => set_up_backup_key(account, typed),
        Some(previous) => set_up_backup_key_again(account, typed, previous),
    };
    match set_up {
        Ok(key) => {
            write_whole(dir, BACKUP_KEY_FILE, &key.stored_form())?;
            println!("backup-key: set");
        }
        Err(error) => refused("backup-key", &error),
    }
    Ok(())
}

/// `backup-key-check`: whether the backup key stored in `dir` vouches for the
/// account keys stored there, and whether the recovery code signed the last
/// replacement of them.
pub fn check(dir: &Path) -> Result<()> {
    let account = PairingAccountKeys::from_stored(read(dir, ACCOUNT_FILE)?)?;
    let key = stored(dir)?.context("no backup key")?;
    println!(
        "backup-key: vouches={} replaced-by-code={}",
        key.vouches_for(Arc::clone(&account)),
        key.replaced_by_code(account)
    );
    Ok(())
}

/// `backup-write`: the device in `dir` writes a backup of `vaults` into
/// `out`, from a fresh read of its stored fleet.
pub async fn write(
    dir: &Path,
    out: &Path,
    device_name: &str,
    written_at: Option<u64>,
    vaults: &VaultArgs<'_>,
) -> Result<()> {
    let account = PairingAccountKeys::from_stored(read(dir, ACCOUNT_FILE)?)?;
    if !dir.join(BACKUP_KEY_FILE).exists() {
        println!("refused: backup-key not-set-up");
        return Ok(());
    }
    // A stored key that doesn't read back is a refusal, as a client reports
    // it, not a crash.
    let key = match BackupKey::from_stored(read(dir, BACKUP_KEY_FILE)?) {
        Ok(key) => key,
        Err(error) => {
            refused("backup", &error);
            return Ok(());
        }
    };
    let device = Device::open(dir, "writer").await?;
    // The node shuts down however the write goes.
    let attempt = async {
        let mut fleet = Fleet::open(dir)?;
        fleet.open_doc(&device).await?;
        let read = fleet.read(&device).await?;
        let ticket = device.node.share_doc(fleet.doc.clone(), true).await?;
        let given = vault_inputs(&read, vaults)?;
        Ok::<_, anyhow::Error>(write_backup(
            account,
            key,
            read.succession.clone(),
            crate::account_removal::accepted_epoch(dir)?,
            ticket.into_bytes(),
            device.device_id().to_vec(),
            device_name.to_owned(),
            written_at.map_or_else(now, Ok)?,
            given,
        ))
    }
    .await;
    device.node.shutdown().await?;
    let written = attempt?;
    match written {
        Ok(file) => self::written(out, &file),
        Err(error) => {
            refused("backup", &error);
            Ok(())
        }
    }
}

/// The local vaults a hand-made backup carries, in keys-account's form.
fn local_backup_vaults(vaults: &[VaultArg]) -> Result<Vec<keys_account::backup::BackupVault>> {
    use keys_account::backup as bk;
    vaults
        .iter()
        .map(|vault| -> Result<bk::BackupVault> {
            let input = vault.input(BackupVaultOrigin::Local, local_id(&vault.name))?;
            Ok(bk::BackupVault {
                id: input.vault_id.as_slice().try_into()?,
                name: input.name,
                kind: bk::VaultKind::Local,
                kdbx: input.kdbx.into(),
                keyfile: input.keyfile.map(Into::into),
                password: input.password.map(Into::into),
            })
        })
        .collect()
}

/// `backup-pad-chain`: a backup of local `vaults` by the account of `dir`
/// replaced `links` times, each replacement signed by the identity key it
/// replaces (keys-account's `adversarial::pad_record`), the record carried
/// past each. Sealed with `seal`, so the record must vouch for the last
/// keys, with no account section.
pub fn pad_chain(
    dir: &Path,
    out: &Path,
    links: usize,
    device_name: &str,
    vaults: &[VaultArg],
) -> Result<()> {
    use keys_account::backup as bk;
    let account = keys_pairing::AccountKeys::from_stored(&read(dir, ACCOUNT_FILE)?)?;
    let record = bk::BackupKeyRecord::from_bytes(&read(dir, BACKUP_KEY_FILE)?)?;
    let recovery = account.recovery_public_key();
    let (account, record) = match bk::adversarial::pad_record(account, &record, links, None) {
        Ok(padded) => padded,
        Err(bk::adversarial::PadError::BackupKey(bk::BackupKeyError::ChainTooLong)) => {
            println!("refused: backup-key chain-too-long");
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    };
    println!("backup chain-links {}", record.chain(&recovery)?.links);
    println!("backup record-bytes {}", record.to_bytes().len());
    println!("backup record-max-bytes {}", bk::MAX_RECORD_BYTES);
    let writer = bk::BackupWriter {
        account: &account,
        record: &record,
        device_id: DeviceId::from_bytes(
            crate::account_pair::device_keys(dir)?
                .device_id()
                .as_slice()
                .try_into()?,
        ),
        device_name,
        written_at: now()?,
    };
    // No account section: the chain is what's under test, and a hand-made
    // section's stand-in ticket would be refused on opening.
    let file = bk::seal(&writer, None, &local_backup_vaults(vaults)?)?;
    written(out, &file)
}

/// `backup-replay-chain`: a backup of local `vaults` by the account of
/// `dir`, its record's chain walking the code's one link twice
/// (keys-account's `adversarial::replayed_record`), or, `after_set_up_again`,
/// walking it again under a binding set up again that already counts it
/// (`adversarial::replayed_after_set_up_again`), sealed with
/// `seal_unvouched` since no honest seal takes such a record.
pub fn replay_chain(
    dir: &Path,
    code_file: &Path,
    out: &Path,
    device_name: &str,
    vaults: &[VaultArg],
    after_set_up_again: bool,
) -> Result<()> {
    use keys_account::backup as bk;
    let account = keys_pairing::AccountKeys::from_stored(&read(dir, ACCOUNT_FILE)?)?;
    let record = bk::BackupKeyRecord::from_bytes(&read(dir, BACKUP_KEY_FILE)?)?;
    let secret = keys_account::parse_recovery_code(&read_code(code_file)?)
        .context("the recovery code doesn't read")?;
    let (writer_keys, replayed) = if after_set_up_again {
        bk::adversarial::replayed_after_set_up_again(&account, &record, &secret)?
    } else {
        bk::adversarial::replayed_record(&account, &record, &secret)?
    };
    let writer = bk::BackupWriter {
        account: &writer_keys,
        record: &replayed,
        device_id: DeviceId::from_bytes(
            crate::account_pair::device_keys(dir)?
                .device_id()
                .as_slice()
                .try_into()?,
        ),
        device_name,
        written_at: now()?,
    };
    let file = bk::seal_unvouched(&writer, None, &local_backup_vaults(vaults)?)?;
    written(out, &file)
}

/// `backup-forge-writer`: a backup of local `vaults`, sealed to the backup
/// key of the device in `dir`, but signed by the account's keys replaced
/// with no link in the record to vouch for them, through keys-account's
/// adversarial hook rather than the seam.
pub fn forge_writer(dir: &Path, out: &Path, device_name: &str, vaults: &[VaultArg]) -> Result<()> {
    use keys_account::backup as bk;
    let account = keys_pairing::AccountKeys::from_stored(&read(dir, ACCOUNT_FILE)?)?;
    let unlinked = account.replaced()?;
    let record = bk::BackupKeyRecord::from_bytes(&read(dir, BACKUP_KEY_FILE)?)?;
    let section = bk::BackupAccount {
        fleet_doc: unhex32(&String::from_utf8(read(dir, FLEET_DOC_FILE)?)?)?,
        fleet_epoch: 0,
        fleet_key: keys_pairing::FleetKey::from_stored(&read(dir, FLEET_KEY_FILE)?)?,
        fleet_ticket: b"forged".to_vec().into(),
        people: bk::PeopleSecrets::default(),
    };
    let vaults_in = local_backup_vaults(vaults)?;
    let writer = bk::BackupWriter {
        account: &unlinked,
        record: &record,
        device_id: DeviceId::from_bytes(
            crate::account_pair::device_keys(dir)?
                .device_id()
                .as_slice()
                .try_into()?,
        ),
        device_name,
        written_at: now()?,
    };
    let file = bk::seal_unvouched(&writer, Some(&section), &vaults_in)?;
    written(out, &file)
}

/// `backup-restore`: open `file` with the code typed into `code_file`, and
/// write its vaults into `out_dir`, which must not exist yet. A refused
/// backup writes nothing.
pub fn restore(file: &Path, code_file: &Path, out_dir: &Path) -> Result<()> {
    if out_dir.exists() {
        println!("refused: restore-target-exists");
        return Ok(());
    }
    let typed = read_code(code_file)?;
    let check = read_recovery_code(typed.clone());
    if check != RecoveryCodeCheck::Valid {
        println!("refused: recovery-code {}", describe_check(check));
        return Ok(());
    }
    let bytes = fs::read(file).with_context(|| format!("reading {}", file.display()))?;
    let opened = match open_backup(bytes, typed) {
        Ok(opened) => opened,
        Err(error) => {
            refused("backup", &error);
            return Ok(());
        }
    };
    println!("backup: opened");
    println!("backup writer-device {}", opened.device_name);
    println!("backup generation {}", opened.standing.generation);
    println!(
        "backup vouched-by-code {}",
        if opened.vouched_by_code { "yes" } else { "no" }
    );
    if let Some(account) = &opened.account {
        println!("backup account fleet-epoch {}", account.fleet_epoch);
        println!(
            "backup account ticket-for-fleet-doc {}",
            yes(write_ticket_document(&account.fleet_ticket)
                .is_some_and(|doc| doc.as_slice() == account.fleet_doc_id))
        );
    } else {
        println!("backup account none");
    }
    // Every vault is checked before anything is written, so a refusal
    // leaves no half-restored directory. A name is the writer's, a lost
    // device's included: it must be one keyhole writes, and distinct.
    let mut names: Vec<&str> = opened.vaults.iter().map(|v| v.name.as_str()).collect();
    if names.iter().any(|name| !is_vault_name(name)) {
        bail!("a vault name in the backup isn't one keyhole writes");
    }
    names.sort_unstable();
    names.dedup();
    if names.len() != opened.vaults.len() {
        bail!("two vaults in the backup share a name");
    }
    crate::account::make_secret_dir(out_dir)?;
    if let Some(account) = &opened.account {
        write_secret(
            out_dir,
            RESTORED_FLEET_KEY_FILE,
            &account.fleet_key.stored_form(),
        )?;
        write_secret(
            out_dir,
            RESTORED_FLEET_DOC_FILE,
            hex(&account.fleet_doc_id).as_bytes(),
        )?;
    }
    for vault in &opened.vaults {
        let name = &vault.name;
        write_secret(out_dir, &format!("{name}.kdbx"), &vault.kdbx)?;
        if let Some(keyfile) = &vault.keyfile {
            write_secret(out_dir, &format!("{name}.{KEYFILE_EXTENSION}"), keyfile)?;
        }
        if let Some(password) = &vault.password {
            write_secret(
                out_dir,
                &format!("{name}.{PASSWORD_EXTENSION}"),
                password.as_bytes(),
            )?;
        }
        let kind = match vault.kind {
            BackupVaultKind::Local => "local".to_owned(),
            BackupVaultKind::Synced { epoch } => format!("synced epoch={epoch}"),
        };
        println!(
            "vault {name} restored {kind} keyfile={} password={}",
            yes(vault.keyfile.is_some()),
            yes(vault.password.is_some()),
        );
    }
    Ok(())
}

/// `backup-choose`: which of `files` to restore under the code typed into
/// `code_file`.
pub fn choose(code_file: &Path, files: &[PathBuf]) -> Result<()> {
    let typed = read_code(code_file)?;
    let mut opened = Vec::new();
    for file in files {
        let bytes = fs::read(file).with_context(|| format!("reading {}", file.display()))?;
        match open_backup(bytes, typed.clone()) {
            Ok(backup) => opened.push((file, backup.standing)),
            Err(error) => println!(
                "refused: backup {} {}",
                file.display(),
                kebab(&format!("{error:?}"))
            ),
        }
    }
    let standings = opened
        .iter()
        .map(|(_, standing)| standing.clone())
        .collect();
    let named = |index: u32| -> Result<String> {
        let (file, _) = opened
            .get(usize::try_from(index)?)
            .context("an index choose gave")?;
        Ok(file.display().to_string())
    };
    match choose_backup(standings)? {
        None => println!("backup choose none"),
        Some(BackupChoice::Preferred { index }) => {
            println!("backup choose preferred {}", named(index)?);
        }
        Some(BackupChoice::Disagree { indices }) => {
            let chosen = indices.into_iter().map(named).collect::<Result<Vec<_>>>()?;
            println!("backup choose disagree {}", chosen.join(" "));
        }
    }
    Ok(())
}

pub(crate) fn read_code(code_file: &Path) -> Result<String> {
    fs::read_to_string(code_file).with_context(|| format!("reading {}", code_file.display()))
}

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

impl VaultArg {
    /// This vault, read from its files, as `origin` with id `vault_id`.
    fn input(&self, origin: BackupVaultOrigin, vault_id: Vec<u8>) -> Result<BackupVaultInput> {
        let read_file = |path: &Path| -> Result<Vec<u8>> {
            fs::read(path).with_context(|| format!("reading {}", path.display()))
        };
        Ok(BackupVaultInput {
            vault_id,
            name: self.name.clone(),
            origin,
            kdbx: read_file(&self.kdbx)?,
            keyfile: Some(read_file(&self.keyfile)?),
            password: Some(String::from_utf8(read_file(&self.password)?)?),
        })
    }
}

/// What `backup-write` hands over: each vault read from its files, a synced
/// one as the fixture vault of its name at the epoch `read` indexes it.
fn vault_inputs(read: &FleetReadResult, vaults: &VaultArgs<'_>) -> Result<Vec<BackupVaultInput>> {
    let mut inputs = Vec::new();
    for vault in vaults.local {
        inputs.push(vault.input(BackupVaultOrigin::Local, local_id(&vault.name))?);
    }
    for vault in vaults.shared_in {
        inputs.push(vault.input(BackupVaultOrigin::SharedIn, local_id(&vault.name))?);
    }
    for vault in vaults.synced {
        let id = crate::account_pair::fixture_vault_id(&vault.name)
            .or_else(|| crate::account_removal::fixture_vault_id(&vault.name))
            .with_context(|| format!("no fixture vault named {}", vault.name))?;
        let epoch = read
            .vaults
            .iter()
            .find(|indexed| indexed.vault_id == id)
            // One the index lacks is given at its first epoch, for the
            // write to refuse.
            .map_or(crate::account_removal::VAULT_FIRST_EPOCH, |indexed| {
                indexed.epoch
            });
        inputs.push(vault.input(BackupVaultOrigin::Synced { epoch }, id.to_vec())?);
    }
    Ok(inputs)
}

/// A local or shared-in vault's id in keyhole: its name's bytes,
/// zero-padded to 16.
fn local_id(name: &str) -> Vec<u8> {
    let mut id = name.as_bytes().to_vec();
    id.resize(VAULT_ID_BYTES, 0);
    id
}

fn unhex32(text: &str) -> Result<[u8; 32]> {
    let bytes = crate::account_net::unhex(text.trim())?;
    bytes
        .as_slice()
        .try_into()
        .context("a document id is 32 bytes")
}

fn yes(flag: bool) -> &'static str {
    if flag { "yes" } else { "no" }
}

fn written(out: &Path, file: &[u8]) -> Result<()> {
    let (dir, name) = (
        out.parent().context("an output path")?,
        out.file_name().context("an output file name")?,
    );
    write_secret(dir, &name.to_string_lossy(), file)?;
    println!("backup: written");
    println!(
        "backup chunks {}",
        (file.len() - BACKUP_HEADER_BYTES).div_ceil(BACKUP_SEALED_CHUNK_BYTES)
    );
    println!("backup header-bytes {BACKUP_HEADER_BYTES}");
    println!("backup chunk-bytes {BACKUP_SEALED_CHUNK_BYTES}");
    Ok(())
}

/// A refusal, by its kind alone: a vault it names is the scenario's to
/// know, and its id isn't printed.
fn refused(what: &str, error: &BackupFfiError) {
    let debug = format!("{error:?}");
    let kind = debug.split([' ', '(']).next().unwrap_or_default();
    println!("refused: {what} {}", kebab(kind));
}
