//! `sync-serve`'s part in the account moving to a new fleet document, run
//! by the sync service as a client drives it through `keys-ffi`.
//!
//! `--remove-device <dir>` removes the device whose directory that is, once
//! the service's read of the fleet lists it: the service makes the new fleet
//! document and key, writes it, and writes the old document's successor and
//! tombstone. With `--write-off` it writes off the vault the account
//! indexes (by the id the device keeps); otherwise none. With `--rekey` it
//! re-keys the vault the account indexes (by the id the device keeps) under
//! a keyfile minted for it, for every remaining device but those
//! `--leave-out` names; the service makes its new document, and each device
//! it was re-keyed for takes the re-key up once it names the move.
//! `--write-off-vault` writes off another vault, named by its id in the
//! account, which this device need not have.
//! Without `--rekey`, a removed device that may hold a vault the account indexes
//! gets the removal refused (naming the vaults it would leave open to the
//! device) and the run ends.
//!
//! `--lost-or-stolen` keeps the devices whose directories `--keep` names
//! (this device always remains) and removes every other, replacing the
//! account's keys under the recovery code in `--recovery-code` (a throwaway
//! account's own), or without it under the keys being replaced. It makes
//! the new account keys and keeps them (`account.keys.new`) before calling,
//! as a client does, so a run asked again carries on with the same keys.
//!
//! With `--new-recovery-code` too, it changes the account's recovery code:
//! it makes the new one, leaves it in that file and types it back from there
//! before calling, and the new account keys are the ones made with it. A run
//! asked again reads the code back from the file. Without the old code, every
//! other device, and this one if it stopped before naming the move, asks
//! about it (`serve: asks about a new recovery code`), with its characters.
//! The run that made it says yes to its own; elsewhere `--compare-new-code`
//! names the file the user puts the characters in that they read off the
//! device that made it, which shows them once it has moved.
//!
//! Every run takes up a move the service reports, as a client does: a
//! move run here, or one another device ran that the service followed on
//! its own. It names the new fleet key and document (and, after Lost or
//! Stolen, the new identity), which is what the service takes as accepting
//! the move, then stores them in place of the old. After Lost or Stolen it
//! waits until the new document's read holds this device's enrolment signed
//! by the new identity key and (unless this device ran it and kept them)
//! the new account keys sealed to it, then stores those, and only then the
//! move, so a run stopped before then still names the old document and
//! finds its successor again. keyhole keeps these in separate files, so a
//! run stopped between them leaves a device that can't name its account;
//! a client keeps them in one record.
//!
//! `--forget-account` forgets the account once the service has its node:
//! the service deletes the fleet documents and gives the node a new author
//! and identity, then the run deletes the account's keys and the device's,
//! as a client does to leave an account, and ends.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use std::sync::Arc;

use keys_ffi::{
    CheckedRecoveryCode, DeviceSyncKeys, DeviceVaultKey, FleetKey, FleetVaultHere,
    NewRecoveryCodeAsks, PairingAccountKeys, PairingAccountPublicKeys, SyncAccount, SyncFleetMove,
    SyncRekeyedVault, SyncRemovalRefused, SyncService, SyncVerbError,
};

use crate::account::{
    ACCOUNT_FILE, DEVICE_SYNC_FILE, DEVICE_VAULT_FILE, ENROLMENT_FILE, RECOVERY_CODE_FILE, read,
    write_secret,
};
use crate::account_net::{SYNC_POLL, SYNC_WAIT};
use crate::account_pair::{FLEET_DOC_FILE, FLEET_KEY_FILE, device_id_at, device_keys, write_whole};
use crate::pairing::hex;
use crate::sync_serve::{RemoveDevice, Serve};

/// The account keys Lost or Stolen replaces the account's with, kept from
/// before the call until the move is named.
const NEW_ACCOUNT_FILE: &str = "account.keys.new";
/// Where account keys taken up came from, if this device ran the replacement.
const KEPT: &str = "kept";

/// What a client deletes to leave an account: the account's keys and this
/// device's.
const ACCOUNT_FILES: [&str; 8] = [
    ACCOUNT_FILE,
    NEW_ACCOUNT_FILE,
    RECOVERY_CODE_FILE,
    ENROLMENT_FILE,
    FLEET_KEY_FILE,
    FLEET_DOC_FILE,
    DEVICE_SYNC_FILE,
    DEVICE_VAULT_FILE,
];

/// Waits until the service's read lists every device in `devices`, or
/// `deadline` passes. With the recovery code (`with_code`), a removed device
/// the code can bring back counts too.
async fn wait_until_listed(
    service: &SyncService,
    devices: &[Vec<u8>],
    with_code: bool,
    deadline: tokio::time::Instant,
) -> Result<()> {
    while !service.account_status().read.is_some_and(|read| {
        devices.iter().all(|wanted| {
            read.devices
                .iter()
                .any(|device| device.enrolment.device_id == *wanted)
                || (with_code && read.can_bring_back_with_code.contains(wanted))
        })
    }) {
        if tokio::time::Instant::now() >= deadline {
            bail!("the fleet never listed the devices asked about");
        }
        tokio::time::sleep(SYNC_POLL).await;
    }
    Ok(())
}

/// Removes the device `removing` names from the account, once the service's
/// read lists it and every device to leave out, asking again while the fleet
/// hasn't been read enough, as a client does. Any other refusal ends the run.
pub async fn remove_device(
    service: &SyncService,
    dir: &Path,
    removing: &RemoveDevice,
    rekeyed: RekeyedTo,
    written_off: Vec<Vec<u8>>,
) -> Result<()> {
    let removed = device_id_at(&removing.device)?;
    let mut not_members = device_ids_at(&removing.leave_out)?;
    not_members.push(removed.clone());
    let deadline = tokio::time::Instant::now() + SYNC_WAIT;
    wait_until_listed(service, &not_members, false, deadline).await?;
    if let Some(told) = &removing.once {
        println!("serve: ready to remove a device");
        while !told.exists() {
            if tokio::time::Instant::now() >= deadline {
                bail!("never told to remove the device");
            }
            tokio::time::sleep(SYNC_POLL).await;
        }
    }
    let account = PairingAccountKeys::from_stored(read(dir, ACCOUNT_FILE)?)?;
    // Minted once, so asking again finishes the same removal.
    let keyfile = new_keyfile()?;
    let members = listed_but(service, &not_members);
    loop {
        match service
            .remove_device(
                removed.clone(),
                Arc::clone(&account),
                rekeyed_vaults(&rekeyed, &keyfile, &members),
                written_off.clone(),
            )
            .await
        {
            Ok(moved) => {
                println!("serve: removed device epoch={}", moved.epoch);
                return Ok(());
            }
            Err(SyncVerbError::FleetUnread) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(SYNC_POLL).await;
            }
            // As a client does at each unlock, so that the vault is known to
            // open here with the account's password.
            Err(SyncVerbError::RemovalRefused {
                reason: SyncRemovalRefused::PasswordDiffers { .. },
            }) if tokio::time::Instant::now() < deadline => {
                let my_key = DeviceVaultKey::from_stored(read(dir, DEVICE_VAULT_FILE)?)?;
                match service.take_part(my_key).await {
                    Ok(part) if part.password_differs.is_empty() => {}
                    Ok(_) => bail!("removal refused (the vault's password differs)"),
                    Err(SyncVerbError::FleetUnread) => tokio::time::sleep(SYNC_POLL).await,
                    Err(error) => bail!("taking part before a removal was refused ({error:?})"),
                }
            }
            Err(error) => bail!("removal refused ({error:?})"),
        }
    }
}

/// What `--rekey-vault` or `--put-back` was asked.
pub struct RekeyVaultArgs {
    /// The devices to leave out: each its directory, or a file holding its
    /// id.
    pub leave_out: Vec<PathBuf>,
    /// Whether to put back a vault the account doesn't index.
    pub put_back: bool,
}

/// Re-keys the vault `vault_id` on its own, or puts it back,
/// once the service's read lists
/// this device and every device to leave out, asking again while the fleet
/// hasn't been read enough. Its members are every other device listed. Any
/// other refusal ends the run.
pub async fn rekey_vault(
    service: &SyncService,
    dir: &Path,
    vault_id: &str,
    args: &RekeyVaultArgs,
    new_password: Option<Vec<u8>>,
) -> Result<()> {
    let left_out = device_ids_at(&args.leave_out)?;
    let me = device_keys(dir)?.device_id();
    let deadline = tokio::time::Instant::now() + SYNC_WAIT;
    let listed: Vec<Vec<u8>> = left_out.iter().cloned().chain([me]).collect();
    wait_until_listed(service, &listed, false, deadline).await?;
    let account = PairingAccountKeys::from_stored(read(dir, ACCOUNT_FILE)?)?;
    let my_key = DeviceVaultKey::from_stored(read(dir, DEVICE_VAULT_FILE)?)?;
    let members = listed_but(service, &left_out);
    loop {
        let (vault, account) = (vault_id.to_owned(), Arc::clone(&account));
        let (chosen, my_key) = (members.clone(), Arc::clone(&my_key));
        let (done, asked) = if args.put_back {
            let asked = service.put_back_vault(vault, account, chosen, my_key).await;
            ("put back", asked)
        } else {
            let asked = service
                .rekey_vault(vault, account, chosen, my_key, new_password.clone())
                .await;
            ("re-keyed", asked)
        };
        match asked {
            Ok(()) => {
                println!("serve: {done} the vault members={}", members.len());
                return Ok(());
            }
            Err(SyncVerbError::FleetUnread) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(SYNC_POLL).await;
            }
            Err(error) => bail!("re-keying the vault refused ({error:?})"),
        }
    }
}

/// The ids of the devices `devices` name: each its directory, or a file
/// holding its id.
fn device_ids_at(devices: &[PathBuf]) -> Result<Vec<Vec<u8>>> {
    devices.iter().map(|device| device_id_at(device)).collect()
}

/// The devices the service's read lists, but for those in `left_out`.
fn listed_but(service: &SyncService, left_out: &[Vec<u8>]) -> Vec<Vec<u8>> {
    service
        .account_status()
        .read
        .map(|read| {
            read.devices
                .into_iter()
                .map(|device| device.enrolment.device_id)
                .filter(|device| !left_out.contains(device))
                .collect()
        })
        .unwrap_or_default()
}

/// A keyfile for the vaults a move re-keys.
fn new_keyfile() -> Result<Vec<u8>> {
    keys_ffi::generate_keyfile().map_err(|e| anyhow::anyhow!("keyfile: {e:?}"))
}

/// The vault `vault_id` names, if any, re-keyed under `keyfile` for
/// `members`.
fn rekeyed_vaults(
    rekeyed: &RekeyedTo,
    keyfile: &[u8],
    members: &[Vec<u8>],
) -> Vec<SyncRekeyedVault> {
    (rekeyed.vault_id.iter())
        .map(|vault_id| SyncRekeyedVault {
            vault_id: vault_id.clone(),
            keyfile: keyfile.to_vec(),
            members: members.to_vec(),
            new_password: rekeyed.new_password.clone(),
        })
        .collect()
}

/// The vault a move re-keys, by its id in the account, if it does, and the
/// password it changes it to, if it does that.
#[derive(Default)]
pub struct RekeyedTo {
    pub vault_id: Option<Vec<u8>>,
    pub new_password: Option<Vec<u8>>,
}

/// What `--lost-or-stolen` was asked.
pub struct LostOrStolenArgs {
    /// The devices to keep: each its directory, or a file holding its id.
    pub keep: Vec<PathBuf>,
    /// The file holding the account's recovery code, if the user has it.
    pub recovery_code: Option<PathBuf>,
    /// The file to leave a new recovery code in, if the code changes.
    pub new_recovery_code: Option<PathBuf>,
    /// Re-key the vault the account indexes, for this device and those kept
    /// but for `leave_out`.
    pub rekey: bool,
    /// The devices kept, but left out of that re-key: each its directory, or
    /// a file holding its id.
    pub leave_out: Vec<PathBuf>,
}

/// Says which vaults and which People Lost or Stolen would leave out, as a
/// client does before it starts, and how many of the devices that stay hold
/// each vault. `account` is the keys the account is left with.
async fn print_left_out(
    service: &SyncService,
    dir: &Path,
    account: Arc<PairingAccountKeys>,
    vault: &str,
    rekeyed: Option<&Vec<u8>>,
    survivors: &[Vec<u8>],
) -> Result<()> {
    let mut here = Vec::new();
    if let Some(vault_id) = rekeyed {
        here.push(FleetVaultHere {
            vault_id: vault_id.clone(),
            doc_id: service
                .doc_of(vault.to_owned())
                .await?
                .context("a vault to re-key that isn't synced here")?,
        });
    }
    let fleet = service
        .account_status()
        .read
        .context("no read of the fleet")?;
    let left_out = fleet.succession.vaults_left_out(
        DeviceSyncKeys::from_stored(read(dir, DEVICE_SYNC_FILE)?)?,
        here,
        survivors.to_vec(),
    )?;
    for vault in left_out {
        println!(
            "serve: would leave out {} held-by={}",
            hex(&vault.vault_id),
            vault.held_by.len()
        );
    }
    let people = fleet.succession.people_left_out(
        DeviceSyncKeys::from_stored(read(dir, DEVICE_SYNC_FILE)?)?,
        account,
        survivors.to_vec(),
    )?;
    for person in people {
        let known = fleet.people.person(person)?;
        println!(
            "serve: would leave out person={}",
            known.and_then(|p| p.name).as_deref().unwrap_or("unnamed")
        );
    }
    Ok(())
}

/// Runs Lost or Stolen once the service's read lists this device and every
/// device to keep (or the code can bring them back), asking again while the fleet hasn't been read enough.
/// Any other refusal ends the run.
pub async fn lost_or_stolen(
    service: &SyncService,
    dir: &Path,
    vault: &str,
    args: &LostOrStolenArgs,
    rekeyed: Option<Vec<u8>>,
) -> Result<()> {
    let survivors = device_ids_at(&args.keep)?;
    let left_out = device_ids_at(&args.leave_out)?;
    let me = device_keys(dir)?.device_id();
    let deadline = tokio::time::Instant::now() + SYNC_WAIT;
    let listed: Vec<Vec<u8>> = survivors.iter().cloned().chain([me]).collect();
    wait_until_listed(service, &listed, args.recovery_code.is_some(), deadline).await?;
    let account = PairingAccountKeys::from_stored(read(dir, ACCOUNT_FILE)?)?;
    let (new_account, new_code) = new_keys(dir, &account, args.new_recovery_code.as_deref())?;
    print_left_out(
        service,
        dir,
        Arc::clone(&new_account),
        vault,
        rekeyed.as_ref(),
        &survivors,
    )
    .await?;
    let rekeyed = RekeyedTo {
        vault_id: rekeyed,
        new_password: None,
    };
    let recovery_code = args
        .recovery_code
        .as_deref()
        .map(|path| {
            String::from_utf8(fs::read(path).context("reading the recovery code")?)
                .context("the recovery code")
        })
        .transpose()?;
    let my_enrolment = read(dir, ENROLMENT_FILE)?;
    // The backup key held before the run: its generation is the one the
    // code raises.
    let backup_key = crate::backup::stored(dir)?;
    let members: Vec<Vec<u8>> = listed
        .into_iter()
        .filter(|device| !left_out.contains(device))
        .collect();
    // Minted once, so asking again finishes the same replacement.
    let keyfile = new_keyfile()?;
    loop {
        let (survivors, account) = (survivors.clone(), Arc::clone(&account));
        let (enrolment, rekeyed) = (
            my_enrolment.clone(),
            rekeyed_vaults(&rekeyed, &keyfile, &members),
        );
        let ran = if let Some(new_code) = &new_code {
            let (old_code, new_code) = (recovery_code.clone(), Arc::clone(new_code));
            service
                .change_recovery_code(survivors, account, old_code, new_code, enrolment, rekeyed)
                .await
        } else {
            service
                .lost_or_stolen(
                    survivors,
                    account,
                    Arc::clone(&new_account),
                    recovery_code.clone(),
                    backup_key.clone(),
                    enrolment,
                    rekeyed,
                )
                .await
        };
        match ran {
            Ok(moved) => {
                println!(
                    "serve: lost or stolen epoch={} with-code={}",
                    moved.epoch,
                    recovery_code.is_some()
                );
                return Ok(());
            }
            Err(SyncVerbError::FleetUnread) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(SYNC_POLL).await;
            }
            Err(error) => bail!("lost or stolen refused ({error:?})"),
        }
    }
}

/// The keys to replace `account` with, kept in `dir` from before the call,
/// and the new recovery code they are under, left in `paper`, if it changes.
fn new_keys(
    dir: &Path,
    account: &PairingAccountKeys,
    paper: Option<&Path>,
) -> Result<(Arc<PairingAccountKeys>, Option<Arc<CheckedRecoveryCode>>)> {
    if dir.join(NEW_ACCOUNT_FILE).exists() {
        let kept = PairingAccountKeys::from_stored(read(dir, NEW_ACCOUNT_FILE)?)?;
        let code = paper
            .map(|paper| {
                let typed = crate::backup::read_code(paper)?;
                anyhow::Ok(CheckedRecoveryCode::again(Arc::clone(&kept), typed)?)
            })
            .transpose()?;
        return Ok((kept, code));
    }
    let code = paper
        .map(|paper| crate::account_removal::write_down("serve", paper))
        .transpose()?;
    let keys = match &code {
        Some(code) => code.new_account(),
        None => account.replaced()?,
    };
    write_secret(dir, NEW_ACCOUNT_FILE, &keys.stored_form())?;
    Ok((keys, code))
}

/// A move that replaced the account's keys, named, whose account keys this
/// device hasn't taken up yet.
pub struct AwaitedKeys {
    identity: Vec<u8>,
    /// The new account encryption key the replacement signed, which the
    /// keys taken up must hold.
    encryption: Vec<u8>,
    recovery: Vec<u8>,
    moved: SyncFleetMove,
}

/// Says which move waits to be named, by its document, when it isn't
/// `last`.
pub fn print_held_move(service: &SyncService, last: &mut Option<Vec<u8>>) {
    let waiting = service.account_status().moved.map(|moved| moved.doc_id);
    if waiting != *last {
        println!(
            "serve: move waits doc={}",
            waiting.as_deref().map_or("none".to_owned(), hex)
        );
        *last = waiting;
    }
}

/// Says what a new recovery code waiting for this device's user asks, when
/// that isn't `last`, and answers it as a client does: yes unasked to the
/// change this device made itself, stopped before it moved; otherwise once
/// the characters the user has read off the device that made the change turn
/// up, yes if they are the ones asked with. Returns what it asks.
pub async fn answer_new_code(
    serve: &Serve,
    service: &SyncService,
    last: Option<NewRecoveryCodeAsks>,
) -> Result<Option<NewRecoveryCodeAsks>> {
    let Some(asks) = service.account_status().new_recovery_code else {
        return Ok(None);
    };
    if last.as_ref() != Some(&asks) {
        println!(
            "serve: asks about a new recovery code keeps-this-device={} characters={}",
            asks.keeps_this_device, asks.characters
        );
    }
    if kept_new_keys(&serve.device)?.is_some_and(|kept| kept.recovery == asks.change) {
        println!("serve: the new recovery code is its own");
    } else {
        let Some(read_off) = (serve.compare_new_code.as_ref()).filter(|file| file.exists()) else {
            return Ok(Some(asks));
        };
        let characters = fs::read_to_string(read_off).context("the characters read off")?;
        fs::remove_file(read_off).context("taking the characters read off")?;
        if characters.trim() != asks.characters {
            println!("serve: other characters, so no yes");
            return Ok(Some(asks));
        }
    }
    match service.follow_new_recovery_code(asks.change.clone()).await {
        Ok(()) => println!("serve: said yes to the new recovery code"),
        Err(error) => println!("serve: new recovery code refused ({error:?})"),
    }
    Ok(Some(asks))
}

/// The public half of the account keys this device kept for a replacement it
/// began and hasn't taken up.
fn kept_new_keys(dir: &Path) -> Result<Option<PairingAccountPublicKeys>> {
    if !dir.join(NEW_ACCOUNT_FILE).exists() {
        return Ok(None);
    }
    let kept = PairingAccountKeys::from_stored(read(dir, NEW_ACCOUNT_FILE)?)?;
    Ok(Some(kept.public_keys()))
}

/// Takes up the move the service reports, if one waits: names its fleet
/// key and document (and new identity), then stores them in place of the
/// old. A move that replaced the account's keys that this device didn't
/// run is stored once its account keys are taken up: `awaited` holds it
/// until then. Says whether it named one.
pub async fn take_up_move(
    service: &SyncService,
    dir: &Path,
    awaited: &mut Option<AwaitedKeys>,
) -> Result<bool> {
    if let Some(waiting) = awaited {
        if take_up_account_keys(service, dir, waiting)? {
            *awaited = None;
        }
        return Ok(false);
    }
    let Some(moved) = service.account_status().moved else {
        return Ok(false);
    };
    let account = PairingAccountKeys::from_stored(read(dir, ACCOUNT_FILE)?)?;
    let old_recovery = account.public_keys().recovery;
    // Stored before the move is named: only until then is a device that
    // stops handed the replacement again.
    if let Some(key) = &moved.new_backup_key {
        crate::backup::renew(dir, "serve", key)?;
    } else if let Some(replacement) = &moved.replacement {
        crate::backup::carry(dir, "serve", replacement, &old_recovery)?;
    }
    let recovery = moved.new_recovery.clone().unwrap_or(old_recovery);
    let identity = moved
        .new_identity
        .clone()
        .unwrap_or(account.public_keys().identity);
    service
        .set_account(Some(SyncAccount {
            identity: identity.clone(),
            recovery: recovery.clone(),
            fleet_key: Arc::clone(&moved.fleet_key),
            doc_id: moved.doc_id.clone(),
        }))
        .await?;
    println!(
        "serve: named move epoch={} doc={}",
        moved.epoch,
        hex(&moved.doc_id)
    );
    if moved.new_recovery.is_some() {
        println!("serve: follows a new recovery code");
    }
    if moved.new_identity.is_none() {
        store_move(dir, &moved.fleet_key, &moved.doc_id)?;
        return Ok(true);
    }
    let encryption = moved
        .new_encryption
        .clone()
        .context("a move with a new identity but no new encryption key")?;
    *awaited = Some(AwaitedKeys {
        identity,
        encryption,
        recovery,
        moved,
    });
    Ok(true)
}

/// The account keys this device kept for Lost or Stolen, if it ran the
/// replacement whose identity is `identity`.
fn kept_new_account(dir: &Path, identity: &[u8]) -> Result<Option<Arc<PairingAccountKeys>>> {
    if !dir.join(NEW_ACCOUNT_FILE).exists() {
        return Ok(None);
    }
    let kept = PairingAccountKeys::from_stored(read(dir, NEW_ACCOUNT_FILE)?)?;
    Ok((kept.public_keys().identity == identity).then_some(kept))
}

/// Once the new document's read holds this device's enrolment signed by the
/// new identity key, and the new account keys (those this device kept, if
/// it ran the replacement, else those sealed to it), stores them, then the
/// move: whether it did.
fn take_up_account_keys(service: &SyncService, dir: &Path, waiting: &AwaitedKeys) -> Result<bool> {
    let Some(view) = service
        .account_status()
        .read
        .filter(|view| view.epoch == Some(waiting.moved.epoch))
    else {
        return Ok(false);
    };
    let me = DeviceSyncKeys::from_stored(read(dir, DEVICE_SYNC_FILE)?)?;
    let Some(enrolment) = view.succession.enrolment(Arc::clone(&me)) else {
        return Ok(false);
    };
    let (keys, from) = match kept_new_account(dir, &waiting.identity)? {
        Some(kept) => (kept, KEPT),
        None => match view.succession.take_up_account_keys(
            me,
            DeviceVaultKey::from_stored(read(dir, DEVICE_VAULT_FILE)?)?,
            waiting.identity.clone(),
            waiting.encryption.clone(),
            waiting.recovery.clone(),
        )? {
            Some(sealed) => (sealed, "sealed"),
            None => return Ok(false),
        },
    };
    write_whole(dir, ENROLMENT_FILE, &enrolment)?;
    write_whole(dir, ACCOUNT_FILE, &keys.stored_form())?;
    match fs::remove_file(dir.join(NEW_ACCOUNT_FILE)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(e).context("delete the kept account keys");
        }
        _ => {}
    }
    store_move(dir, &waiting.moved.fleet_key, &waiting.moved.doc_id)?;
    // Only the device that made the change shows them.
    if from == KEPT && waiting.moved.new_recovery.is_some() {
        println!(
            "serve: shows the new recovery code's characters={}",
            keys.new_recovery_code_characters()
        );
    }
    println!(
        "serve: took up the account keys epoch={} from={from}",
        waiting.moved.epoch
    );
    Ok(true)
}

/// The epoch the account moved on to, if the service's read says this
/// device (`me`) was removed from it, as a client decides it: the read lists
/// it as removed and names a successor, and no move waits for it to take up.
pub fn removed_from_account(service: &SyncService, me: &[u8]) -> Option<u64> {
    let status = service.account_status();
    if status.moved.is_some() {
        return None;
    }
    let read = status.read?;
    if !read.removed.iter().any(|device| device == me) {
        return None;
    }
    read.successor_epoch
}

/// Stores a named move's fleet key and document in place of the old.
fn store_move(dir: &Path, fleet_key: &FleetKey, doc_id: &[u8]) -> Result<()> {
    write_whole(dir, FLEET_KEY_FILE, &fleet_key.stored_form())?;
    write_whole(dir, FLEET_DOC_FILE, hex(doc_id).as_bytes())
}

/// Forgets the account, then deletes the account's keys and the device's.
pub async fn forget(service: &SyncService, dir: &Path) -> Result<()> {
    // The service forgets on a running node.
    service.account_node().await?;
    service.forget_account().await?;
    for name in ACCOUNT_FILES {
        let path = dir.join(name);
        match fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(e).with_context(|| format!("delete {}", path.display()));
            }
            _ => {}
        }
    }
    println!("serve: account forgotten");
    Ok(())
}
