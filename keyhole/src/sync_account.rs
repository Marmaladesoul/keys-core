//! `sync-serve`'s account: the account and Add Device on the sync service's
//! own node, as a client drives them through `keys-ffi`.
//!
//! The service holds the fleet document once it is named
//! ([`SyncService::set_account`]): it reads it whenever it changes, keeps
//! what each read says to keep, and takes the roster from it. So a run
//! names the account and writes records, and nothing more; it never reads
//! the document itself.
//!
//! A run can make a new account on a fresh device (`--new-account`), join
//! one by being added from a rendezvous (`--join-account`, a fresh device
//! too), or name the account its device directory already holds, which
//! `account-fleet-create` or `account-pair-*` may have made. A device in the
//! account can then add another (`--add-device`). Pairing runs on the
//! service's node, before the device is enrolled on the joining side, and
//! uses the same rendezvous and output as `account-pair-*`.
//!
//! The device's files are those `account-pair-*` keeps, less what the
//! service keeps in its own state (what a read kept, the last sequence).

use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use std::sync::Arc;

use keys_ffi::keys_iroh_sync::{
    PairingAdvertisement, PairingDeviceKind, PairingLink, PairingListener, PairingRole,
    PairingTarget,
};
use keys_ffi::{
    FleetKey, FleetReadResult, PairingAccountKeys, PairingDeviceKeys, SyncAccount, SyncAccountNode,
    SyncService, generate_pairing_account,
};

use crate::account::{
    ACCOUNT_FILE, ENROLMENT_FILE, RECOVERY_CODE_FILE, make_secret_dir, read, store_device,
    write_secret,
};
use crate::account_net::{SYNC_POLL, SYNC_WAIT, unhex};
use crate::account_pair::{
    DEVICE, FLEET_DOC_FILE, FLEET_KEY_FILE, NEW_PLATFORM, PAIRED_FLEET_DEVICES, PairingNode,
    TRUSTED_PLATFORM, device_public_keys, enrolment_record, info_record, name_record, pair_in,
    pair_into,
};
use crate::pairing::hex;

/// How a run comes by its account.
pub enum AccountSource {
    /// The account the device directory holds.
    Stored,
    /// A new account, on a fresh device named `name`.
    Create { name: String },
    /// An account this fresh device, named `name`, is added to from the
    /// rendezvous.
    Join { rendezvous: PathBuf, name: String },
}

/// What a run does about its account before it syncs.
pub struct AccountSetup {
    pub source: AccountSource,
    /// Add the device found in this rendezvous, once in the account.
    pub add_device: Option<PathBuf>,
    /// In a pairing, the new device shows the code.
    pub flipped: bool,
}

impl AccountSetup {
    /// Whether the run makes its device, in a fresh directory.
    pub fn makes_device(&self) -> bool {
        !matches!(self.source, AccountSource::Stored)
    }
}

impl PairingNode for SyncAccountNode {
    fn endpoint_id(&self) -> Vec<u8> {
        SyncAccountNode::endpoint_id(self)
    }

    fn listen(&self, role: PairingRole) -> Result<Arc<PairingListener>> {
        Ok(self.pairing_listen(role, DEVICE)?)
    }

    async fn call(&self, target: PairingTarget) -> Result<Arc<PairingLink>> {
        Ok(self.pairing_call(target, DEVICE).await?)
    }

    async fn approach(&self, target: PairingTarget) -> Result<Arc<PairingLink>> {
        Ok(self.pairing_approach(target, DEVICE).await?)
    }

    fn advertisement(&self, set_up: bool, kind: PairingDeviceKind) -> Result<PairingAdvertisement> {
        Ok(self.pairing_advertisement(set_up, kind)?)
    }
}

/// A fresh device in `dir`: its keys, stored. The service makes its node's
/// identity as it first binds.
pub fn make_device(dir: &Path) -> Result<()> {
    make_secret_dir(dir)?;
    store_device(dir, &PairingDeviceKeys::generate()?)
}

/// Names the device's account to the service, making or joining it first
/// as `setup` says, then adds a device if asked. Once a pairing has run,
/// waits until the service's read of the fleet holds both devices.
pub async fn set_up(service: &SyncService, dir: &Path, setup: &AccountSetup) -> Result<()> {
    // The pairing links stay open until the fleet holds both devices, so
    // neither side's session ends under the other.
    let mut links = Vec::new();
    match &setup.source {
        AccountSource::Stored => service.set_account(Some(stored(dir)?)).await?,
        AccountSource::Create { name } => create(service, dir, name).await?,
        AccountSource::Join { rendezvous, name } => {
            links.push(join(service, dir, rendezvous, name, setup.flipped).await?);
        }
    }
    if let Some(rendezvous) = &setup.add_device {
        links.push(add_device(service, dir, rendezvous, setup.flipped).await?);
    }
    if !links.is_empty() {
        wait_for_pair(service).await?;
    }
    Ok(())
}

/// The account a device directory holds.
fn stored(dir: &Path) -> Result<SyncAccount> {
    let account = PairingAccountKeys::from_stored(read(dir, ACCOUNT_FILE)?)?;
    Ok(SyncAccount {
        identity: account.public_keys().identity,
        recovery: account.public_keys().recovery,
        fleet_key: FleetKey::from_stored(read(dir, FLEET_KEY_FILE)?)?,
        doc_id: unhex(std::str::from_utf8(&read(dir, FLEET_DOC_FILE)?)?)?,
    })
}

/// A new account with its fleet document, and this device's first records:
/// its enrolment, what it says about itself and its name.
async fn create(service: &SyncService, dir: &Path, name: &str) -> Result<()> {
    let account = generate_pairing_account()?;
    write_secret(dir, ACCOUNT_FILE, &account.keys.stored_form())?;
    write_secret(
        dir,
        RECOVERY_CODE_FILE,
        account.recovery_secret.recovery_code().as_bytes(),
    )?;
    let fleet_key = FleetKey::generate()?;
    let doc = service.create_fleet().await?;
    write_secret(dir, FLEET_KEY_FILE, &fleet_key.stored_form())?;
    write_secret(dir, FLEET_DOC_FILE, hex(&doc).as_bytes())?;
    let node = service.account_node().await?;
    let public_keys = device_public_keys(dir)?;
    let device_id = public_keys.signing.clone();
    let enrolment = account
        .keys
        .enrol_device(public_keys, node.endpoint_id(), node.author_id())?;
    write_secret(dir, ENROLMENT_FILE, &enrolment)?;
    service
        .set_account(Some(SyncAccount {
            identity: account.keys.public_keys().identity,
            recovery: account.keys.public_keys().recovery,
            fleet_key,
            doc_id: doc,
        }))
        .await?;
    for record in [
        enrolment_record(enrolment),
        info_record(TRUSTED_PLATFORM),
        name_record(&device_id, name),
    ] {
        service.write_fleet(record).await?;
    }
    println!("serve: account created");
    Ok(())
}

/// Add Device on the new device: pairs on the service's node, stores the
/// bundle, joins the fleet document, names the account (so the service
/// reads this device's keys afresh) and writes this device's first records.
async fn join(
    service: &SyncService,
    dir: &Path,
    rendezvous: &Path,
    name: &str,
    flipped: bool,
) -> Result<Arc<PairingLink>> {
    let node = service.account_node().await?;
    let public_keys = device_public_keys(dir)?;
    let device_id = public_keys.signing.clone();
    let (bundle, link) = pair_into(
        node.as_ref(),
        rendezvous,
        flipped,
        public_keys,
        node.author_id(),
    )
    .await?;
    write_secret(dir, ACCOUNT_FILE, &bundle.account.stored_form())?;
    write_secret(dir, FLEET_KEY_FILE, &bundle.fleet_key.stored_form())?;
    let doc = service.join_fleet(bundle.fleet_ticket).await?;
    write_secret(dir, FLEET_DOC_FILE, hex(&doc).as_bytes())?;
    println!("new: joined fleet");
    // Stored last: from here the device is enrolled, and its keys are read.
    write_secret(dir, ENROLMENT_FILE, &bundle.enrolment)?;
    service
        .set_account(Some(SyncAccount {
            identity: bundle.account.public_keys().identity,
            recovery: bundle.account.public_keys().recovery,
            fleet_key: bundle.fleet_key,
            doc_id: doc,
        }))
        .await?;
    for record in [
        enrolment_record(bundle.enrolment),
        info_record(NEW_PLATFORM),
        name_record(&device_id, name),
    ] {
        service.write_fleet(record).await?;
    }
    println!("new: wrote enrolment");
    Ok(link)
}

/// Add Device on the side already in the account: pairs on the service's
/// node, sends the bundle with a ticket for the fleet document, and writes
/// the new device's enrolment.
async fn add_device(
    service: &SyncService,
    dir: &Path,
    rendezvous: &Path,
    flipped: bool,
) -> Result<Arc<PairingLink>> {
    let account = PairingAccountKeys::from_stored(read(dir, ACCOUNT_FILE)?)?;
    let fleet_key = FleetKey::from_stored(read(dir, FLEET_KEY_FILE)?)?;
    let ticket = service.share_fleet().await?;
    let node = service.account_node().await?;
    let (enrolment, link) = pair_in(
        node.as_ref(),
        rendezvous,
        flipped,
        account,
        fleet_key,
        ticket,
    )
    .await?;
    service.write_fleet(enrolment_record(enrolment)).await?;
    println!("trusted: wrote enrolment");
    Ok(link)
}

/// Waits until the service's read of the fleet holds both paired devices,
/// each with its name and what it says about itself: what each side wrote
/// takes a moment to sync across.
async fn wait_for_pair(service: &SyncService) -> Result<()> {
    let deadline = tokio::time::Instant::now() + SYNC_WAIT;
    loop {
        let status = service.account_status();
        if status.read.as_ref().is_some_and(paired) {
            println!("serve: account paired");
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            bail!(
                "the other device's records never synced across ({})",
                describe_account(service)
            );
        }
        tokio::time::sleep(SYNC_POLL).await;
    }
}

fn paired(read: &FleetReadResult) -> bool {
    read.devices.len() == PAIRED_FLEET_DEVICES
        && read
            .devices
            .iter()
            .all(|d| d.name.is_some() && d.info.is_some())
}

/// The account's status as one greppable line: the phase, the devices the
/// fleet holds, the roster and any problems.
pub fn describe_account(service: &SyncService) -> String {
    let status = service.account_status();
    let (devices, roster) = status.read.as_ref().map_or((0, 0), |read| {
        (read.devices.len(), read.roster.device_ids().len())
    });
    format!(
        "{} devices={devices} roster={roster} problems={:?}",
        format!("{:?}", status.phase).to_lowercase(),
        status.problems
    )
}

/// How many devices the roster holds, for `serve: roster` lines.
pub fn roster_size(service: &SyncService) -> Option<usize> {
    service
        .account_status()
        .read
        .map(|read| read.roster.device_ids().len())
}
