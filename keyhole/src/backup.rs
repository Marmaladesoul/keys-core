//! `backup-*`: the disaster-recovery backup driven through the `keys-ffi`
//! seam, against a device directory made by `account-create`.
//!
//! - `backup-setup`: the backup key of an account made without one, or set
//!   up again over the one the directory holds, from its recovery code
//!   typed once.
//! - `backup-write`: a backup of vault files and their keyfiles, sealed by
//!   the device in the directory.
//! - `backup-restore`: a backup opened with the recovery code alone, its
//!   vaults and keyfiles written into a fresh directory.
//! - `backup-choose`: which of several backups to restore.
//! - `backup-forge-writer`: a backup sealed to the account's backup key but
//!   signed by account keys its record doesn't vouch for. A hostile file,
//!   not a client capability, so it goes around the seam.
//!
//! A vault's contents are opaque to the format: keyhole puts in its own
//! stand-in, the vault's name, its `.kdbx` bytes and its keyfile's bytes,
//! each with a 4-byte length. Its vault id is the name's bytes, zero-padded
//! to 16 (so names are at most 16 bytes, and distinct). What a client puts
//! in a vault's contents is a decision of its own.
//!
//! Output is one `what: detail` line per fact; a refusal is a
//! `refused: <what> <reason>` line and still exits 0. Codes, keyfiles and
//! vault bytes are never printed.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use keys_ffi::{
    BACKUP_HEADER_BYTES, BACKUP_SEALED_CHUNK_BYTES, BackupChoice, BackupFfiError, BackupKey,
    BackupVaultContents, DeviceSyncKeys, PairingAccountKeys, PairingRecoverySecret,
    RecoveryCodeCheck, choose_backup, open_backup, read_recovery_code, seal_backup,
    set_up_backup_key, set_up_backup_key_again,
};

use crate::account::{ACCOUNT_FILE, DEVICE_SYNC_FILE, describe_check, read, write_secret};
use crate::account_pair::write_whole;
use crate::pairing::kebab;

/// The backup key's file in a device directory, beside the account's keys.
pub(crate) const BACKUP_KEY_FILE: &str = "backup.key";
/// Length of a vault id.
const VAULT_ID_BYTES: usize = 16;
/// Each of keyhole's stand-in contents fields has a 4-byte length.
const CONTENTS_LENGTH_BYTES: usize = 4;

/// One `--vault name=kdbx:keyfile`.
#[derive(Clone)]
pub struct VaultArg {
    name: String,
    kdbx: PathBuf,
    keyfile: PathBuf,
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
        let (name, paths) = text.split_once('=').ok_or("expected name=kdbx:keyfile")?;
        let (kdbx, keyfile) = paths.rsplit_once(':').ok_or("expected name=kdbx:keyfile")?;
        if !is_vault_name(name) {
            return Err(format!(
                "a vault name is 1 to {VAULT_ID_BYTES} bytes, no '/' or NUL, not '.' or '..'"
            ));
        }
        Ok(Self {
            name: name.to_owned(),
            kdbx: kdbx.into(),
            keyfile: keyfile.into(),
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

/// The backup key stored in `dir`, if it has one.
pub(crate) fn stored(dir: &Path) -> Result<Option<Arc<BackupKey>>> {
    if !dir.join(BACKUP_KEY_FILE).exists() {
        return Ok(None);
    }
    Ok(Some(BackupKey::from_stored(read(dir, BACKUP_KEY_FILE)?)?))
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

/// `backup-write`: seal `vaults` by the device in `dir` into `out`.
pub fn write(
    dir: &Path,
    out: &Path,
    device_name: &str,
    written_at: Option<u64>,
    vaults: &[VaultArg],
) -> Result<()> {
    let account = PairingAccountKeys::from_stored(read(dir, ACCOUNT_FILE)?)?;
    let Some(key) = stored(dir)? else {
        println!("refused: backup-key not-set-up");
        return Ok(());
    };
    match seal_backup(
        account,
        key,
        device_id(dir)?,
        device_name.to_owned(),
        written_at.map_or_else(now, Ok)?,
        contents(vaults)?,
    ) {
        Ok(file) => written(out, &file, vaults.len()),
        Err(error) => {
            refused("backup", &error);
            Ok(())
        }
    }
}

/// `backup-forge-writer`: as `backup-write`, but signed by the account's
/// keys replaced with no link in the record to vouch for them, through
/// keys-account's adversarial hook rather than the seam.
pub fn forge_writer(dir: &Path, out: &Path, device_name: &str, vaults: &[VaultArg]) -> Result<()> {
    use keys_account::backup as bk;
    let account = keys_pairing::AccountKeys::from_stored(&read(dir, ACCOUNT_FILE)?)?;
    let unlinked = account.replaced()?;
    let record = bk::BackupKeyRecord::from_bytes(&read(dir, BACKUP_KEY_FILE)?)?;
    let vaults_in = contents(vaults)?
        .into_iter()
        .map(|vault| -> Result<bk::BackupVault> {
            Ok(bk::BackupVault {
                id: vault.vault_id.as_slice().try_into()?,
                contents: vault.contents.into(),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let writer = bk::BackupWriter {
        account: &unlinked,
        record: &record,
        device_id: device_id(dir)?.as_slice().try_into()?,
        device_name,
        written_at: now()?,
    };
    let file = bk::seal_unvouched(&writer, &vaults_in)?;
    written(out, &file, vaults.len())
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
    // Every vault is read and checked before anything is written, so a
    // refusal leaves no half-restored directory. A name is the writer's, a
    // lost device's included: it must be one keyhole writes, match the
    // vault's id, and be distinct.
    let mut restored = Vec::new();
    for vault in &opened.vaults {
        let [name, kdbx, keyfile] = split_contents(&vault.contents)?;
        let name = std::str::from_utf8(name).context("a vault name")?;
        if !is_vault_name(name) || vault_id(name) != vault.vault_id {
            bail!("a vault name in the backup isn't one keyhole writes for its id");
        }
        restored.push((name, kdbx, keyfile));
    }
    // Ids are distinct (the format refuses a repeat), and a name is its id.
    crate::account::make_secret_dir(out_dir)?;
    for (name, kdbx, keyfile) in restored {
        write_secret(out_dir, &format!("{name}.kdbx"), kdbx)?;
        write_secret(out_dir, &format!("{name}.keyfile"), keyfile)?;
        println!("vault {name} restored");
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

fn read_code(code_file: &Path) -> Result<String> {
    fs::read_to_string(code_file).with_context(|| format!("reading {}", code_file.display()))
}

/// This device's id: its signing key.
fn device_id(dir: &Path) -> Result<Vec<u8>> {
    Ok(DeviceSyncKeys::from_stored(read(dir, DEVICE_SYNC_FILE)?)?.signing_public_key())
}

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

/// keyhole's stand-in contents for each vault.
fn contents(vaults: &[VaultArg]) -> Result<Vec<BackupVaultContents>> {
    vaults
        .iter()
        .map(|vault| {
            let kdbx = fs::read(&vault.kdbx)
                .with_context(|| format!("reading {}", vault.kdbx.display()))?;
            let keyfile = fs::read(&vault.keyfile)
                .with_context(|| format!("reading {}", vault.keyfile.display()))?;
            let mut contents = Vec::new();
            for field in [vault.name.as_bytes(), &kdbx, &keyfile] {
                contents.extend_from_slice(&u32::try_from(field.len())?.to_be_bytes());
                contents.extend_from_slice(field);
            }
            Ok(BackupVaultContents {
                vault_id: vault_id(&vault.name),
                contents,
            })
        })
        .collect()
}

/// A vault's id in keyhole: its name's bytes, zero-padded to 16.
fn vault_id(name: &str) -> Vec<u8> {
    let mut id = name.as_bytes().to_vec();
    id.resize(VAULT_ID_BYTES, 0);
    id
}

fn split_contents(contents: &[u8]) -> Result<[&[u8]; 3]> {
    let mut rest = contents;
    let mut fields = [&[][..]; 3];
    for field in &mut fields {
        let Some((length, after)) = rest.split_first_chunk::<CONTENTS_LENGTH_BYTES>() else {
            bail!("a vault's contents aren't keyhole's");
        };
        let length = usize::try_from(u32::from_be_bytes(*length))?;
        let Some((value, after)) = after.split_at_checked(length) else {
            bail!("a vault's contents aren't keyhole's");
        };
        *field = value;
        rest = after;
    }
    if !rest.is_empty() {
        bail!("a vault's contents aren't keyhole's");
    }
    Ok(fields)
}

fn written(out: &Path, file: &[u8], vaults: usize) -> Result<()> {
    let (dir, name) = (
        out.parent().context("an output path")?,
        out.file_name().context("an output file name")?,
    );
    write_secret(dir, &name.to_string_lossy(), file)?;
    println!("backup: written vaults={vaults}");
    println!(
        "backup chunks {}",
        (file.len() - BACKUP_HEADER_BYTES).div_ceil(BACKUP_SEALED_CHUNK_BYTES)
    );
    println!("backup header-bytes {BACKUP_HEADER_BYTES}");
    println!("backup chunk-bytes {BACKUP_SEALED_CHUNK_BYTES}");
    Ok(())
}

fn refused(what: &str, error: &BackupFfiError) {
    println!("refused: {what} {}", kebab(&format!("{error:?}")));
}
