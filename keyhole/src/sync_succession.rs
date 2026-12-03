//! `sync-serve`'s part in the account moving to a new fleet document, run
//! by the sync service as a client drives it through `keys-ffi`.
//!
//! `--remove-device <dir>` removes the device whose directory that is, once
//! the service's read of the fleet lists it: the service makes the new fleet
//! document and key, writes it, and writes the old document's successor and
//! tombstone. It writes off no vault. With `--rekey` it re-keys the vault
//! the account indexes (by the id the device keeps) under a keyfile minted
//! for it, for every remaining device; the service makes its new document,
//! and each remaining device takes the re-key up once it names the move.
//! Without it, a removed device that may hold a vault the account indexes
//! gets the removal refused (naming the vaults it would leave open to the
//! device) and the run ends.
//!
//! Every run takes up a move the service reports, as a client does: a
//! removal run here, or one another device ran that the service followed
//! on its own. It names the new fleet key and document, which is what the
//! service takes as accepting the move, then stores them in place of the
//! old.
//!
//! `--forget-account` forgets the account once the service has its node:
//! the service deletes the fleet documents and gives the node a new author
//! and identity, then the run deletes the account's keys and the device's,
//! as a client does to leave an account, and ends.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};
use std::sync::Arc;

use keys_ffi::{
    DeviceVaultKey, PairingAccountKeys, SyncAccount, SyncRekeyedVault, SyncService, SyncVerbError,
};

use crate::account::{
    ACCOUNT_FILE, DEVICE_SYNC_FILE, DEVICE_VAULT_FILE, ENROLMENT_FILE, RECOVERY_CODE_FILE, read,
};
use crate::account_net::{SYNC_POLL, SYNC_WAIT};
use crate::account_pair::{FLEET_DOC_FILE, FLEET_KEY_FILE, device_public_keys, write_whole};
use crate::pairing::hex;

/// What a client deletes to leave an account: the account's keys and this
/// device's.
const ACCOUNT_FILES: [&str; 7] = [
    ACCOUNT_FILE,
    RECOVERY_CODE_FILE,
    ENROLMENT_FILE,
    FLEET_KEY_FILE,
    FLEET_DOC_FILE,
    DEVICE_SYNC_FILE,
    DEVICE_VAULT_FILE,
];

/// Removes the device whose directory is `removed_dir` from the account,
/// once the service's read lists it, asking again while the fleet hasn't
/// been read enough, as a client does. Any other refusal ends the run.
pub async fn remove_device(
    service: &SyncService,
    dir: &Path,
    removed_dir: &Path,
    rekeyed: Option<Vec<u8>>,
) -> Result<()> {
    let removed = device_public_keys(removed_dir)?.signing;
    let deadline = tokio::time::Instant::now() + SYNC_WAIT;
    while !service.account_status().read.is_some_and(|read| {
        read.devices
            .iter()
            .any(|device| device.enrolment.device_id == removed)
    }) {
        if tokio::time::Instant::now() >= deadline {
            bail!("the fleet never listed the device to remove");
        }
        tokio::time::sleep(SYNC_POLL).await;
    }
    let account = PairingAccountKeys::from_stored(read(dir, ACCOUNT_FILE)?)?;
    let my_key = DeviceVaultKey::from_stored(read(dir, DEVICE_VAULT_FILE)?)?;
    // Minted once, so asking again finishes the same removal.
    let keyfile = keys_ffi::generate_keyfile().map_err(|e| anyhow::anyhow!("keyfile: {e:?}"))?;
    let members: Vec<Vec<u8>> = service
        .account_status()
        .read
        .map(|read| {
            read.devices
                .into_iter()
                .map(|device| device.enrolment.device_id)
                .filter(|device| *device != removed)
                .collect()
        })
        .unwrap_or_default();
    loop {
        let rekeyed = rekeyed
            .iter()
            .map(|vault_id| SyncRekeyedVault {
                vault_id: vault_id.clone(),
                keyfile: keyfile.clone(),
                members: members.clone(),
            })
            .collect();
        match service
            .remove_device(
                removed.clone(),
                Arc::clone(&account),
                Arc::clone(&my_key),
                rekeyed,
                Vec::new(),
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
            Err(error) => bail!("removal refused ({error:?})"),
        }
    }
}

/// Takes up the move the service reports, if one waits: names its fleet
/// key and document, then stores them in place of the old. Says whether
/// it named one.
pub async fn take_up_move(service: &SyncService, dir: &Path) -> Result<bool> {
    let Some(moved) = service.account_status().moved else {
        return Ok(false);
    };
    if moved.new_identity.is_some() {
        bail!("a move that replaces the account's keys isn't taken up by sync-serve");
    }
    let account = PairingAccountKeys::from_stored(read(dir, ACCOUNT_FILE)?)?;
    service
        .set_account(Some(SyncAccount {
            identity: account.public_keys().identity,
            recovery: account.public_keys().recovery,
            fleet_key: Arc::clone(&moved.fleet_key),
            doc_id: moved.doc_id.clone(),
        }))
        .await?;
    write_whole(dir, FLEET_KEY_FILE, &moved.fleet_key.stored_form())?;
    write_whole(dir, FLEET_DOC_FILE, hex(&moved.doc_id).as_bytes())?;
    println!(
        "serve: named move epoch={} doc={}",
        moved.epoch,
        hex(&moved.doc_id)
    );
    Ok(true)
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
