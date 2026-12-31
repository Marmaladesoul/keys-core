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
//! Or a device opens the Add Device sheet a client shows on both devices
//! (`--sheet`), set up or fresh (`--fresh`): the device the person acts on
//! found the other's advertisement and dials it, typing the code the other
//! shows (`--dials`); the other advertises and waits. The roles follow,
//! once the code has verified, from which device is set up: the one in an
//! account hands over; if neither is, the dialler makes the account first.
//! Two set-up devices check each other; a device that doesn't say whether it
//! is set up never gets as far as a code.
//!
//! Over the public network (`sync-serve --public-network`) the advertising
//! side also leaves its link in the rendezvous, and the dialler dials that,
//! so the two devices can be on different machines with something carrying
//! the rendezvous's files between them.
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
    SyncAccountPhase, SyncAccountProblem, SyncAccountStatus, SyncService, SyncVerbError,
    generate_pairing_account,
};

use crate::account::{
    ACCOUNT_FILE, ENROLMENT_FILE, RECOVERY_CODE_FILE, make_secret_dir, read, store_device,
    write_secret,
};
use crate::account_net::{SYNC_POLL, SYNC_WAIT, unhex};
use crate::account_pair::{
    DEVICE, FLEET_DOC_FILE, FLEET_KEY_FILE, Met, NEW, NEW_PLATFORM, PAIRED_FLEET_DEVICES,
    PairingNode, Reach, TRUSTED, TRUSTED_PLATFORM, Verified, await_dial, device_keys, dial,
    dial_found, enrolment_record, find, hand_over, info_record, meet, name_record, receive_bundle,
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
    /// A fresh device named `name`, in no account until its sheet pairs.
    Fresh { name: String },
}

/// The Add Device sheet, open on this device.
pub struct Sheet {
    pub rendezvous: PathBuf,
    /// The person acted on this device: it dials the other and types the
    /// code the other shows. Otherwise it advertises and shows the code.
    pub dials: bool,
}

/// What a run does about its account before it syncs.
pub struct AccountSetup {
    pub source: AccountSource,
    /// Add the device found in this rendezvous, once in the account.
    pub add_device: Option<PathBuf>,
    /// In a pairing, the new device shows the code.
    pub flipped: bool,
    /// Open the Add Device sheet, once in the account if there is one.
    pub sheet: Option<Sheet>,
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

    fn device_link(&self, set_up: bool, kind: PairingDeviceKind) -> Result<String> {
        Ok(self.pairing_device_link(set_up, kind)?)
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
/// waits until the service's read of the fleet holds both devices, and
/// keeps each pairing open, in the background, until the read holds the
/// device at the other end of it.
pub async fn set_up(
    service: &Arc<SyncService>,
    dir: &Path,
    setup: &AccountSetup,
    reach: Reach,
) -> Result<()> {
    // The pairings (their links, and a dialled side's listener) stay open
    // until the fleet holds the device at the other end, so neither side's
    // session ends under the other.
    let mut links = Vec::new();
    match &setup.source {
        AccountSource::Stored => service.set_account(Some(stored(dir)?)).await?,
        AccountSource::Create { name } => create(service, dir, name).await?,
        AccountSource::Join { rendezvous, name } => {
            links.push(join(service, dir, rendezvous, reach, name, setup.flipped).await?);
        }
        AccountSource::Fresh { .. } => {}
    }
    if let Some(rendezvous) = &setup.add_device {
        links.extend(add_device(service, dir, rendezvous, reach, setup.flipped).await?);
    }
    if let Some(sheet) = &setup.sheet {
        let fresh = match &setup.source {
            AccountSource::Fresh { name } => Some(name.as_str()),
            _ => None,
        };
        links.extend(pair_sheet(service, dir, fresh, sheet, reach).await?);
    }
    if !links.is_empty() {
        let partners: Vec<Vec<u8>> = links
            .iter()
            .map(|verified| verified.link.peer_endpoint_id())
            .collect();
        wait_for_pair(service, reach, &partners).await?;
        hold_until_read(Arc::clone(service), reach, links);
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
    crate::backup::store_new(dir, &account.recovery_secret, account.keys.clone())?;
    let fleet_key = FleetKey::generate()?;
    let doc = service.create_fleet().await?;
    write_secret(dir, FLEET_KEY_FILE, &fleet_key.stored_form())?;
    write_secret(dir, FLEET_DOC_FILE, hex(&doc).as_bytes())?;
    let node = service.account_node().await?;
    let device = device_keys(dir)?;
    let device_id = device.device_id();
    let enrolment = account
        .keys
        .enrol_device(device, node.endpoint_id(), node.author_id())?;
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
    reach: Reach,
    name: &str,
    flipped: bool,
) -> Result<Verified> {
    let node = service.account_node().await?;
    let verified = await_dial(node.as_ref(), rendezvous, reach, NEW, flipped, false).await?;
    join_from(service, dir, name, &verified, flipped).await?;
    Ok(verified)
}

/// Joins the account over a verified pairing: opens the bundle, stores it,
/// joins the fleet document, names the account and writes this device's
/// first records. `shows_code`: this side showed the code.
async fn join_from(
    service: &SyncService,
    dir: &Path,
    name: &str,
    verified: &Verified,
    shows_code: bool,
) -> Result<()> {
    let node = service.account_node().await?;
    let device = device_keys(dir)?;
    let device_id = device.device_id();
    let bundle = receive_bundle(
        verified,
        node.as_ref(),
        NEW,
        shows_code,
        device,
        node.author_id(),
    )
    .await?;
    write_secret(dir, ACCOUNT_FILE, &bundle.account.stored_form())?;
    crate::backup::store_received(dir, NEW, bundle.backup_key.clone())?;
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
    Ok(())
}

/// A ticket for the fleet document, for a pairing bundle: asked again while
/// the account hasn't been read yet. Refused once the account has the most
/// devices it may, which is printed (`serve: add device refused (…)`): no
/// pairing starts and nothing is sent.
async fn fleet_ticket(service: &SyncService) -> Result<Option<String>> {
    let deadline = tokio::time::Instant::now() + SYNC_WAIT;
    loop {
        match service.share_fleet().await {
            Ok(ticket) => return Ok(Some(ticket)),
            Err(SyncVerbError::FleetUnread) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(SYNC_POLL).await;
            }
            Err(error @ SyncVerbError::AccountFull { .. }) => {
                println!("serve: add device refused ({error:?})");
                return Ok(None);
            }
            Err(error) => return Err(error.into()),
        }
    }
}

/// Add Device on the side already in the account: pairs on the service's
/// node, sends the bundle with a ticket for the fleet document, and writes
/// the new device's enrolment. Nothing, if the account has no room for it.
async fn add_device(
    service: &SyncService,
    dir: &Path,
    rendezvous: &Path,
    reach: Reach,
    flipped: bool,
) -> Result<Option<Verified>> {
    // A client offers Add Device once the account's document is open: on a
    // stored account the service may still be opening it.
    let deadline = tokio::time::Instant::now() + SYNC_WAIT;
    while service.account_status().phase != SyncAccountPhase::Open {
        if tokio::time::Instant::now() >= deadline {
            bail!("the fleet document never opened");
        }
        tokio::time::sleep(SYNC_POLL).await;
    }
    // Full accounts are refused before anything is paired.
    if fleet_ticket(service).await?.is_none() {
        return Ok(None);
    }
    let node = service.account_node().await?;
    let verified = dial_found(node.as_ref(), rendezvous, reach, flipped).await?;
    let met = meet_from_service(service, dir, &verified, !flipped).await?;
    Ok(met.then_some(verified))
}

/// A device already in the account, over a verified pairing: adds the other
/// device if it is new, with a ticket for the fleet document read only now
/// the code has verified, as a client reads it, and writes its enrolment; or
/// checks it, if it is in the account too. Whether the other device is one
/// of the account's afterwards. `shows_code`: this side showed the code.
async fn meet_from_service(
    service: &SyncService,
    dir: &Path,
    verified: &Verified,
    shows_code: bool,
) -> Result<bool> {
    let new_device = match meet(verified, TRUSTED, shows_code, dir).await? {
        Met::New(new_device) => new_device,
        Met::Checked => return Ok(true),
        Met::Stranger => return Ok(false),
    };
    let Some(ticket) = fleet_ticket(service).await? else {
        return Ok(false);
    };
    let fleet_key = FleetKey::from_stored(read(dir, FLEET_KEY_FILE)?)?;
    let enrolment = hand_over(verified, TRUSTED, dir, fleet_key, ticket, new_device).await?;
    write_enrolment(service, enrolment).await?;
    Ok(true)
}

/// Writes the enrolment a pairing produced for the other device.
async fn write_enrolment(service: &SyncService, enrolment: Vec<u8>) -> Result<()> {
    service.write_fleet(enrolment_record(enrolment)).await?;
    println!("{TRUSTED}: wrote enrolment");
    Ok(())
}

/// Whether the service has read the fleet document in full, which this
/// driver waits for before indexing the vault.
pub fn read_in_full(service: &SyncService) -> bool {
    let status = service.account_status();
    status.read.is_some()
        && !status.problems.iter().any(|problem| {
            matches!(
                problem,
                SyncAccountProblem::Incomplete | SyncAccountProblem::TooManyEntries
            )
        })
}

/// The Add Device sheet on this device, `fresh` (named so) or in the
/// account. Returns the verified pairing, or nothing when the sheet refused
/// before any code (a device that doesn't say whether it is set up), or the
/// other device turned out to be of another account.
async fn pair_sheet(
    service: &SyncService,
    dir: &Path,
    fresh: Option<&str>,
    sheet: &Sheet,
    reach: Reach,
) -> Result<Option<Verified>> {
    let node = service.account_node().await?;
    let rendezvous = sheet.rendezvous.as_path();
    if !sheet.dials {
        // Showing the code: the side in the account hands over, so a fresh
        // device here joins, whichever device dials.
        let verified = await_dial(
            node.as_ref(),
            rendezvous,
            reach,
            side(fresh),
            true,
            fresh.is_none(),
        )
        .await?;
        let met = match fresh {
            None => meet_from_service(service, dir, &verified, true).await?,
            Some(name) => {
                join_from(service, dir, name, &verified, true).await?;
                true
            }
        };
        return Ok(met.then_some(verified));
    }
    let (claims, target) = find(rendezvous, "sheet", reach).await?;
    let Some(other_set_up) = claims.set_up else {
        println!("sheet: refused needs-newer-keys");
        return Ok(None);
    };
    match (fresh, other_set_up) {
        // A new device to add, or, both being set up, one to check.
        (None, _) => {
            let verified = dial(node.as_ref(), rendezvous, reach, TRUSTED, target, false).await?;
            let met = meet_from_service(service, dir, &verified, false).await?;
            Ok(met.then_some(verified))
        }
        (Some(name), true) => {
            let verified = dial(node.as_ref(), rendezvous, reach, NEW, target, false).await?;
            join_from(service, dir, name, &verified, false).await?;
            Ok(Some(verified))
        }
        (Some(name), false) => {
            // Neither is set up: the account is made only now the code has
            // verified, while the other device waits for the opening.
            let verified = dial(node.as_ref(), rendezvous, reach, TRUSTED, target, false).await?;
            create(service, dir, name).await?;
            let met = meet_from_service(service, dir, &verified, false).await?;
            Ok(met.then_some(verified))
        }
    }
}

/// How a sheet's output names this device before the roles are known.
fn side(fresh: Option<&str>) -> &'static str {
    if fresh.is_some() { NEW } else { TRUSTED }
}

/// Waits until the service's read of the fleet holds both paired devices,
/// each with its name and what it says about itself: what each side wrote
/// takes a moment to sync across.
async fn wait_for_pair(service: &SyncService, reach: Reach, partners: &[Vec<u8>]) -> Result<()> {
    let deadline = tokio::time::Instant::now() + reach.wait();
    loop {
        let status = service.account_status();
        if status
            .read
            .as_ref()
            .is_some_and(|read| paired(read, partners))
        {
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

/// The fleet lists at least the two devices a pairing makes, and the
/// device at the other end of each pairing (by the endpoint it paired
/// from) has said its name and what it is. Only those: a device in a
/// larger account may never say what it is (a made-up one, written by
/// fiat), and the others' records come with them anyway.
fn paired(read: &FleetReadResult, partners: &[Vec<u8>]) -> bool {
    read.devices.len() >= PAIRED_FLEET_DEVICES
        && partners.iter().all(|partner| {
            read.devices.iter().any(|d| {
                d.enrolment.endpoint_id == *partner && d.name.is_some() && d.info.is_some()
            })
        })
}

/// Keeps `links` open, while the service runs on, until its read of the
/// fleet holds the device at the other end of each (by the endpoint it
/// paired from, which it is enrolled under), or another of `reach`'s waits
/// is up, which it says.
/// [`paired`] can hold before then: a device added to an account that
/// already had two finds the other two named at once. The device joining
/// finishes its side of the session after it opens the bundle, and only
/// then writes its records, so once the read holds them it is done; closed
/// sooner, its session ends under it.
fn hold_until_read(service: Arc<SyncService>, reach: Reach, links: Vec<Verified>) {
    let partners: Vec<Vec<u8>> = links
        .iter()
        .map(|verified| verified.link.peer_endpoint_id())
        .collect();
    let deadline = tokio::time::Instant::now() + reach.wait();
    tokio::spawn(async move {
        let holds_partners = |read: &FleetReadResult| {
            partners.iter().all(|partner| {
                read.devices
                    .iter()
                    .any(|d| d.enrolment.endpoint_id == *partner)
            })
        };
        while tokio::time::Instant::now() < deadline
            && !service
                .account_status()
                .read
                .as_ref()
                .is_some_and(holds_partners)
        {
            tokio::time::sleep(SYNC_POLL).await;
        }
        if tokio::time::Instant::now() >= deadline {
            println!("serve: pairing hold expired");
        }
        drop(links);
    });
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

/// Who, by the account's word, hasn't followed its last move, and who
/// answers this device but no longer keeps the document it is on, for
/// `serve:` lines.
pub fn describe_standing(status: &SyncAccountStatus) -> String {
    let yet_to_follow = match &status.yet_to_follow {
        None => "unknown".to_owned(),
        Some(devices) => format!(
            "[{}]",
            devices
                .iter()
                .map(|id| hex(id))
                .collect::<Vec<_>>()
                .join(",")
        ),
    };
    format!(
        "yet-to-follow={yet_to_follow} no-longer-served-by={}",
        status.no_longer_served_by.len()
    )
}

/// How many devices the roster holds, for `serve: roster` lines.
pub fn roster_size(service: &SyncService) -> Option<usize> {
    service
        .account_status()
        .read
        .map(|read| read.roster.device_ids().len())
}
