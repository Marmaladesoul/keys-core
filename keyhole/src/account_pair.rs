//! `account-fleet-create`, `account-pair-trusted`, `account-pair-new` and
//! `account-fleet-read`: Add Device end to end, one device per keyhole
//! process.
//!
//! A directory stands in for one device: its secure storage (the stored
//! forms, one file each, as `account-*` keeps them), its node's identity and
//! document store, and what it keeps between fleet reads (the entries a read
//! said to keep and the last sequence it wrote at). A later process opens
//! the same device from it.
//!
//! The two pairing processes meet through a rendezvous directory, which
//! plays the room they are in: the new device leaves its local-network
//! advertisement there for the device already in the account to find, and
//! the side that shows the code leaves it there for the person to read off
//! and type on the other (`code`, owner-only). Neither ever prints it. Each
//! side leaves a `<side>-done` file once it has read the fleet, and stays up
//! until the other has, so each can fetch what the other wrote.
//!
//! Two devices already in the account that meet this way check each other
//! instead: each learns the other's device id, from the other, and nothing
//! is enrolled.
//!
//! The order is a client's: pair; then over the verified session the new
//! device's keys go to the trusted device and the bundle comes back; the
//! trusted device writes the new device's enrolment into the fleet document;
//! the new device stores the account and fleet keys, joins the document with
//! the bundle's ticket and writes the same enrolment as its first record,
//! then what it says about itself and its name.
//!
//! Output is one `who: what` line per event, for scenarios to grep. Devices
//! are named in it by the name records the fleet holds, so two processes
//! name them alike.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use keys_ffi::keys_iroh_sync::{
    DownloadPolicy, Identity, IrohBinder, IrohNode, NodeConfig, PairingAdvertisement,
    PairingDeviceClaims, PairingDeviceKind, PairingLink, PairingListener, PairingParsedLink,
    PairingRole, PairingRunStream, PairingTarget, PairingTransportKind, PairingTxtEntry,
    bind_local_node_for_testing, pairing_advertised_device, pairing_parse_link,
    pairing_target_from_advertisement,
};
use keys_ffi::{
    DeviceSyncKeys, FleetEntryRecord, FleetKey, FleetReadResult, FleetRecordInput,
    PairingAccountKeys, PairingCredentials, PairingDeviceKeys, PairingDisplaySheet,
    PairingFfiError, PairingNewDevice, PairingOtherDevice, PairingSession, PairingTypeSheet,
    fleet_entry_max_bytes, fleet_entry_to_fetch, generate_pairing_account, open_device_enrolment,
    pairing_policy, read_fleet,
};

use keys_sync::{DocId, EventSink, NodeSecret, Transport, TransportBinder};

use crate::account::{
    ACCOUNT_FILE, DEVICE_SYNC_FILE, DEVICE_VAULT_FILE, ENROLMENT_FILE, RECOVERY_CODE_FILE,
    make_secret_dir, read, store_device, write_secret,
};
use crate::account_net::{SYNC_POLL, SYNC_WAIT, sequence, signed_epoch_records, unhex};
use crate::pairing::{hex, kebab, set_up_word};
use crate::pairing_net::{RUN_START_WAIT, RunEnd, display_run, type_run};

/// A device directory's files beyond the stored keys.
pub(crate) const NODE_IDENTITY_FILE: &str = "node.identity";
pub(crate) const FLEET_KEY_FILE: &str = "fleet.key";
pub(crate) const FLEET_DOC_FILE: &str = "fleet.doc";
/// The account identity key the fleet document is read as, which Lost or
/// Stolen replaces: kept apart from the account keys, readable while locked.
pub(crate) const FLEET_IDENTITY_FILE: &str = "fleet.identity";
/// The recovery key it is read under, which a device that followed the
/// account to a new recovery code locked has before the account keys under
/// it.
pub(crate) const FLEET_RECOVERY_FILE: &str = "fleet.recovery";
pub(crate) const FLEET_KEPT_FILE: &str = "fleet.kept";
pub(crate) const FLEET_SEQUENCE_FILE: &str = "fleet.sequence";
pub(crate) const BLOB_DIR: &str = "node-blobs";
pub(crate) const DOC_DIR: &str = "node-docs";
/// Where [`fleet_write_unserved`] puts content, away from what the device
/// serves.
const UNSERVED_BLOB_DIR: &str = "unserved-blobs";
/// How many times [`fleet_keep_replacing`] goes round its entries between
/// reports.
const ROUNDS_A_REPORT: u64 = 100;

/// A rendezvous directory's files.
const ADVERT_FILE: &str = "advert";
/// The advertising side's link (what its QR code and Copy Link carry), left
/// beside the advertisement over the public network.
const LINK_FILE: &str = "link";
const CODE_FILE: &str = "code";
pub(crate) const TRUSTED_DONE_FILE: &str = "trusted-done";
pub(crate) const NEW_DONE_FILE: &str = "new-done";
/// What a file being written is called until it is whole.
const PARTIAL_SUFFIX: &str = ".partial";

/// Where the scripted "local network" resolves the advertised device.
const LOOPBACK_IP: &str = "127.0.0.1";

/// How the two sides of a pairing reach each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reach {
    /// Over this machine's loopback: the dialler resolves the
    /// advertisement to [`LOOPBACK_IP`].
    Loopback,
    /// Over the public network, as from another machine: the advertising
    /// side also leaves its link, and the dialler dials that (by endpoint
    /// id and relay), as a person scanning the QR code or pasting the link
    /// does.
    Public,
}

/// How long a pairing over the public network waits on the other side: it
/// runs on another machine, reached through a relay, and may be a person
/// (or a script driving a GUI) reading and typing the code, not a process
/// on this one.
const PUBLIC_NETWORK_WAIT: std::time::Duration = std::time::Duration::from_secs(180);

impl Reach {
    /// How long to wait on the other side of the pairing.
    pub(crate) fn wait(self) -> std::time::Duration {
        match self {
            Self::Loopback => SYNC_WAIT,
            Self::Public => PUBLIC_NETWORK_WAIT,
        }
    }

    /// How long the side showing the code waits for the other to type it
    /// and start the run.
    pub(crate) fn run_start_wait(self) -> std::time::Duration {
        match self {
            Self::Loopback => RUN_START_WAIT,
            Self::Public => PUBLIC_NETWORK_WAIT,
        }
    }
}

/// How many devices the fleet holds once the new one has joined.
pub(crate) const PAIRED_FLEET_DEVICES: usize = 2;
/// The bytes of a length in the kept-entries file.
const LENGTH_BYTES: usize = 4;

/// The vault the account starts with, and how it looks.
const VAULT_ID: [u8; 16] = [0x7a; 16];
const VAULT_FIRST_EPOCH: u64 = 1;
const VAULT_PASSWORD: &[u8] = b"keyhole account-pair password";
const VAULT_NAME: &str = "Family";

/// The id of this setup's vault named `name`, if it has one: for
/// `backup-write`.
pub(crate) fn fixture_vault_id(name: &str) -> Option<[u8; 16]> {
    (name == VAULT_NAME).then_some(VAULT_ID)
}
const VAULT_ICON: &str = "house";
const VAULT_COLOUR: u32 = 0x002a_7ab0;

/// What each side says about itself.
pub(crate) const TRUSTED_PLATFORM: &str = "macos";
pub(crate) const NEW_PLATFORM: &str = "android";
/// The kinds each side advertises itself as.
pub(crate) const NEW_KIND: PairingDeviceKind = PairingDeviceKind::AndroidPhone;
pub(crate) const TRUSTED_KIND: PairingDeviceKind = PairingDeviceKind::MacMini;
/// A record's timestamps, which these runs don't look at.
const SCRIPTED_TIME: u64 = 1;

/// Pairing between one account's devices.
pub(crate) const DEVICE: PairingTransportKind = PairingTransportKind::Device;

/// How output names each side of Add Device: the one handing over, and the
/// one joining.
pub(crate) const TRUSTED: &str = "trusted";
pub(crate) const NEW: &str = "new";

// ─── one device, kept in a directory ────────────────────────────────────────

/// A device opened from its directory: its keys and a node on the loopback
/// interface over its own stores.
pub(crate) struct Device {
    pub(crate) dir: PathBuf,
    pub(crate) name: &'static str,
    pub(crate) node: Arc<IrohNode>,
    pub(crate) sync_keys: Arc<DeviceSyncKeys>,
    /// The device's id in the account: its signing key's id.
    pub(crate) id: Vec<u8>,
    pub(crate) author: Vec<u8>,
}

impl Device {
    /// A new device in a fresh directory: its keys and its node's identity,
    /// stored.
    pub(crate) async fn create(dir: &Path, name: &'static str) -> Result<Self> {
        make_secret_dir(dir)?;
        store_device(dir, &PairingDeviceKeys::generate()?)?;
        write_secret(
            dir,
            NODE_IDENTITY_FILE,
            &Identity::generate().secret_key_bytes,
        )?;
        Self::open(dir, name).await
    }

    /// The device stored in `dir`, as a fresh process finds it.
    pub(crate) async fn open(dir: &Path, name: &'static str) -> Result<Self> {
        let sync_keys = DeviceSyncKeys::from_stored(read(dir, DEVICE_SYNC_FILE)?)?;
        let node = bind_local_node_for_testing(NodeConfig {
            identity: Identity {
                secret_key_bytes: read(dir, NODE_IDENTITY_FILE)?,
            },
            blob_dir: dir.join(BLOB_DIR).to_string_lossy().into_owned(),
            doc_dir: dir.join(DOC_DIR).to_string_lossy().into_owned(),
            relay_urls: Vec::new(),
        })
        .await?;
        let author = unhex(&node.author_id().await?)?;
        let id = sync_keys.device_id();
        Ok(Self {
            dir: dir.to_owned(),
            id,
            name,
            node,
            sync_keys,
            author,
        })
    }

    pub(crate) fn device_id(&self) -> &[u8] {
        &self.id
    }
}

/// The keys of the device stored in `dir`.
pub(crate) fn device_keys(dir: &Path) -> Result<Arc<PairingDeviceKeys>> {
    Ok(PairingDeviceKeys::from_stored(
        read(dir, DEVICE_SYNC_FILE)?,
        read(dir, DEVICE_VAULT_FILE)?,
    )?)
}

/// The id of the device `at` names: a device directory, or a file holding
/// the device's id in hex as `keyhole device-id` prints it, for a device
/// whose directory is on another machine.
pub(crate) fn device_id_at(at: &Path) -> Result<Vec<u8>> {
    if at.is_dir() {
        return Ok(device_keys(at)?.device_id());
    }
    let text = fs::read_to_string(at).with_context(|| format!("reading {}", at.display()))?;
    let id = unhex(text.trim()).with_context(|| format!("a device id in {}", at.display()))?;
    ensure!(
        id.len() == keys_pairing::hybrid::KEY_ID_BYTES,
        "{} holds {} bytes, not a device id",
        at.display(),
        id.len()
    );
    Ok(id)
}

/// The account's fleet document as a device keeps it, with what it kept
/// from its last read and the last sequence it wrote at.
pub(crate) struct Fleet {
    pub(crate) identity: Vec<u8>,
    /// The account's recovery public key, which can replace the identity key.
    pub(crate) recovery: Vec<u8>,
    pub(crate) key: Arc<FleetKey>,
    pub(crate) doc: String,
    pub(crate) kept: Vec<FleetEntryRecord>,
    pub(crate) last_sequence: Option<u64>,
}

impl Fleet {
    /// The fleet a device directory holds, read back by a fresh process.
    pub(crate) fn open(dir: &Path) -> Result<Self> {
        let last_sequence = String::from_utf8(read(dir, FLEET_SEQUENCE_FILE)?)?
            .trim()
            .parse()
            .context("the stored sequence")?;
        Ok(Self {
            identity: unhex(std::str::from_utf8(&read(dir, FLEET_IDENTITY_FILE)?)?)?,
            recovery: unhex(std::str::from_utf8(&read(dir, FLEET_RECOVERY_FILE)?)?)?,
            key: FleetKey::from_stored(read(dir, FLEET_KEY_FILE)?)?,
            doc: String::from_utf8(read(dir, FLEET_DOC_FILE)?)?,
            kept: decode_kept(&read(dir, FLEET_KEPT_FILE)?)?,
            last_sequence: Some(last_sequence),
        })
    }

    /// Opens the fleet document from the device's own store.
    pub(crate) async fn open_doc(&self, device: &Device) -> Result<()> {
        if !device.node.open_existing_doc(self.doc.clone()).await? {
            bail!("the fleet document isn't in this device's store");
        }
        Ok(())
    }

    /// Stores the fleet key, the document's id and the identity and recovery
    /// keys it is read under, once.
    pub(crate) fn store_new(&self, dir: &Path) -> Result<()> {
        write_secret(dir, FLEET_IDENTITY_FILE, hex(&self.identity).as_bytes())?;
        write_secret(dir, FLEET_RECOVERY_FILE, hex(&self.recovery).as_bytes())?;
        write_secret(dir, FLEET_KEY_FILE, &self.key.stored_form())?;
        write_secret(dir, FLEET_DOC_FILE, self.doc.as_bytes())
    }

    /// Stores what changes between reads.
    pub(crate) fn store_progress(&self, dir: &Path) -> Result<()> {
        write_whole(dir, FLEET_KEPT_FILE, &encode_kept(&self.kept))?;
        let last = self.last_sequence.context("nothing was written")?;
        write_whole(dir, FLEET_SEQUENCE_FILE, last.to_string().as_bytes())
    }

    /// Seals `record` at this device's next sequence and writes it.
    pub(crate) async fn write(&mut self, device: &Device, record: FleetRecordInput) -> Result<()> {
        let next = sequence(self.last_sequence)?;
        self.last_sequence = Some(next);
        let sealed = device.sync_keys.seal_fleet_record(
            self.key.clone(),
            self.identity.clone(),
            unhex(&self.doc)?,
            next,
            record,
        )?;
        device
            .node
            .set_entry(self.doc.clone(), sealed.key, sealed.value)
            .await?;
        Ok(())
    }

    /// The reader's contract: fetch every entry small enough to be a
    /// record, from any author, read them with what was kept last time, and
    /// keep what the read says to keep. An entry whose fetch fails is left
    /// for the next read. All are fetched at once: a device may stop having
    /// heard of entries whose content it never fetched, and read later with
    /// nobody left to serve them, which then costs one fetch's deadline
    /// however many there are.
    pub(crate) async fn read(&mut self, device: &Device) -> Result<FleetReadResult> {
        let mut under_way = Vec::new();
        for entry in device.node.list_entries(self.doc.clone()).await? {
            if !fleet_entry_to_fetch(entry.size_bytes) {
                continue;
            }
            let (node, doc) = (device.node.clone(), self.doc.clone());
            let fetch = tokio::spawn(async move {
                node.fetch_checked_blob(doc, entry.hash_hex, fleet_entry_max_bytes())
                    .await
            });
            under_way.push((unhex(&entry.author)?, entry.key, fetch));
        }
        let mut fetched = Vec::new();
        for (author, key, fetch) in under_way {
            if let Ok(value) = fetch.await? {
                fetched.push(FleetEntryRecord { author, key, value });
            }
        }
        let read = read_fleet(
            self.identity.clone(),
            self.recovery.clone(),
            self.key.clone(),
            unhex(&self.doc)?,
            self.kept.clone(),
            fetched,
        )?;
        self.kept.clone_from(&read.kept);
        Ok(read)
    }

    /// Reads until the fleet holds both paired devices, each with its name
    /// and what it says about itself, and the vault with its look: what each
    /// side writes takes a moment to sync across.
    async fn read_paired(&mut self, device: &Device) -> Result<FleetReadResult> {
        let deadline = tokio::time::Instant::now() + SYNC_WAIT;
        loop {
            let read = self.read(device).await?;
            if read.devices.len() == PAIRED_FLEET_DEVICES
                && read
                    .devices
                    .iter()
                    .all(|d| d.name.is_some() && d.info.is_some())
                && !read.vaults.is_empty()
                && read.vaults.iter().all(|v| v.look.is_some())
            {
                return Ok(read);
            }
            if tokio::time::Instant::now() >= deadline {
                print_view(device, &read);
                bail!(
                    "{}: the other device's records never synced across",
                    device.name
                );
            }
            tokio::time::sleep(SYNC_POLL).await;
        }
    }
}

pub(crate) fn enrolment_record(enrolment: Vec<u8>) -> FleetRecordInput {
    FleetRecordInput::Enrolment { enrolment }
}

pub(crate) fn info_record(platform: &str) -> FleetRecordInput {
    FleetRecordInput::DeviceInfo {
        platform: platform.to_owned(),
        paired_at: SCRIPTED_TIME,
        last_seen: SCRIPTED_TIME,
    }
}

pub(crate) fn name_record(device_id: &[u8], name: &str) -> FleetRecordInput {
    FleetRecordInput::DeviceName {
        device_id: device_id.to_vec(),
        name: name.to_owned(),
    }
}

/// The fleet as `device` reads it. Devices go by their names; this device
/// is marked.
fn print_view(device: &Device, read: &FleetReadResult) {
    let who = device.name;
    let named = |id: &[u8]| {
        read.devices
            .iter()
            .find(|d| d.enrolment.device_id == id)
            .and_then(|d| d.name.clone())
            .unwrap_or_else(|| "unnamed".to_owned())
    };
    for record in &read.devices {
        let enrolment = &record.enrolment;
        println!(
            "{who}: device {} platform={} self={}",
            named(&enrolment.device_id),
            record.info.as_ref().map_or("-", |i| i.platform.as_str()),
            ok_word(enrolment.device_id == device.device_id()),
        );
    }
    for vault in &read.vaults {
        let look = vault.look.as_ref();
        println!(
            "{who}: vault epoch={} name={} icon={}",
            vault.epoch,
            look.map_or("-", |l| l.name.as_str()),
            look.map_or("-", |l| l.icon.as_str()),
        );
    }
    for refusal in &read.refused {
        println!(
            "{who}: refused reason={}",
            kebab(&format!("{:?}", refusal.reason))
        );
    }
    let mut roster: Vec<String> = read
        .roster
        .device_ids()
        .iter()
        .map(|id| named(id))
        .collect();
    roster.sort_unstable();
    println!("{who}: roster {}", roster.join(","));
}

fn ok_word(flag: bool) -> &'static str {
    if flag { "yes" } else { "no" }
}

// ─── the verbs ──────────────────────────────────────────────────────────────

/// `account-fleet-create`: a fresh account on a fresh device, with its
/// fleet key and document, and the device's first records: its enrolment,
/// what it says about itself, its name, and the account's first vault.
pub async fn fleet_create(dir: &Path, name: &str, without_backup_key: bool) -> Result<()> {
    let device = Device::create(dir, "trusted").await?;
    let account = generate_pairing_account()?;
    write_secret(dir, ACCOUNT_FILE, &account.keys.stored_form())?;
    write_secret(
        dir,
        RECOVERY_CODE_FILE,
        account.recovery_secret.recovery_code().as_bytes(),
    )?;
    if !without_backup_key {
        crate::backup::store_new(dir, &account.recovery_secret, account.keys.clone())?;
    }
    let mut fleet = Fleet {
        identity: account.keys.public_keys().identity,
        recovery: account.keys.public_keys().recovery,
        key: FleetKey::generate()?,
        doc: device.node.create_doc().await?,
        kept: Vec::new(),
        last_sequence: None,
    };
    fleet.store_new(dir)?;
    let enrolment = account.keys.enrol_device(
        device_keys(dir)?,
        device.node.pairing_endpoint_id(),
        device.author.clone(),
    )?;
    write_secret(dir, ENROLMENT_FILE, &enrolment)?;
    let vault_doc = device.node.create_doc().await?;
    let signed = account.keys.sign_vault_epoch(
        VAULT_ID.to_vec(),
        device.node.share_doc(vault_doc, true).await?.into_bytes(),
        VAULT_FIRST_EPOCH,
        keys_ffi::generate_keyfile()?,
        VAULT_PASSWORD.to_vec(),
        enrolment.clone(),
    )?;
    let [secrets, password, epoch] = signed_epoch_records(signed);
    let records = [
        enrolment_record(enrolment),
        info_record(TRUSTED_PLATFORM),
        name_record(device.device_id(), name),
        secrets,
        password,
        epoch,
        FleetRecordInput::VaultLook {
            vault_id: VAULT_ID.to_vec(),
            name: VAULT_NAME.to_owned(),
            icon: VAULT_ICON.to_owned(),
            colour_rgb: VAULT_COLOUR,
        },
    ];
    for record in records {
        fleet.write(&device, record).await?;
    }
    let read = fleet.read(&device).await?;
    fleet.store_progress(dir)?;
    print_view(&device, &read);
    device.node.shutdown().await?;
    Ok(())
}

/// `account-fleet-read`: the fleet as the device in `dir` holds it, read by
/// a fresh process from its own stores. `forget_kept` reads without what the
/// last read kept, from the document store alone.
pub async fn fleet_read(dir: &Path, forget_kept: bool) -> Result<()> {
    let device = Device::open(dir, "reopened").await?;
    let mut fleet = Fleet::open(dir)?;
    if forget_kept {
        fleet.kept.clear();
        println!("reopened: forgets what it kept");
    }
    fleet.open_doc(&device).await?;
    let read = fleet.read(&device).await?;
    print_view(&device, &read);
    device.node.shutdown().await?;
    Ok(())
}

/// `account-fleet-write-unserved`: the stopped device in `dir` writes `count`
/// entries into the fleet document whose content it never serves, so every
/// other device lists them and none can fetch them.
pub async fn fleet_write_unserved(dir: &Path, count: usize) -> Result<()> {
    // Nothing imported into this store outlives the call, so the device's
    // own store never has the content its document then names.
    let nowhere = dir.join(UNSERVED_BLOB_DIR);
    let node = bind_local_node_for_testing(NodeConfig {
        identity: Identity {
            secret_key_bytes: read(dir, NODE_IDENTITY_FILE)?,
        },
        blob_dir: nowhere.to_string_lossy().into_owned(),
        doc_dir: dir.join(DOC_DIR).to_string_lossy().into_owned(),
        relay_urls: Vec::new(),
    })
    .await?;
    let doc = String::from_utf8(read(dir, FLEET_DOC_FILE)?)?;
    ensure!(
        node.open_existing_doc(doc.clone()).await?,
        "the fleet document isn't in this device's store"
    );
    for index in 0..count {
        let entry = format!("unserved-{index}");
        node.set_entry(doc.clone(), entry.clone().into_bytes(), entry.into_bytes())
            .await?;
    }
    println!("author: {}", node.author_id().await?);
    println!("unserved: {count}");
    node.shutdown().await?;
    Ok(())
}

/// `account-fleet-keep-replacing`: the device in `dir`, without the sync
/// service, replaces `count` entries in the fleet document over and over,
/// serving each one's content, until `stop_file` appears.
pub async fn fleet_keep_replacing(
    dir: &Path,
    peers: &Path,
    stop_file: &Path,
    count: usize,
) -> Result<()> {
    let binder = IrohBinder::loopback(dir.join(BLOB_DIR), dir.join(DOC_DIR), peers.to_path_buf());
    let secret = NodeSecret::new(read(dir, NODE_IDENTITY_FILE)?.into());
    // Nothing here acts on what the node hears.
    let (events, _unheard) = EventSink::new();
    let node = binder.bind(secret, events).await?;
    let doc = unhex(&String::from_utf8(read(dir, FLEET_DOC_FILE)?)?)?;
    let doc = DocId(<[u8; 32]>::try_from(doc.as_slice()).context("a document id")?);
    node.open_doc(doc).await?;
    let mut rounds = 0_u64;
    while !stop_file.exists() {
        for index in 0..count {
            let (key, value) = (format!("replaced-{index}"), format!("{index} {rounds}"));
            node.set_entry(doc, key.into_bytes(), value.into_bytes())
                .await?;
        }
        rounds += 1;
        if rounds.is_multiple_of(ROUNDS_A_REPORT) {
            println!("serve: replaced {count} entries {rounds} times");
        }
    }
    node.shutdown().await;
    println!("serve: stopped");
    Ok(())
}

/// `account-pair-trusted`: the device in `dir`, already in the account,
/// finds the new device's advertisement in `rendezvous` and adds it.
/// `flipped`: the new device shows the code and this one types it.
pub async fn pair_trusted(dir: &Path, rendezvous: &Path, flipped: bool) -> Result<()> {
    let device = Device::open(dir, TRUSTED).await?;
    let mut fleet = Fleet::open(dir)?;
    fleet.open_doc(&device).await?;

    let verified = dial_found(device.node.as_ref(), rendezvous, Reach::Loopback, flipped).await?;
    let Met::New(new_device) = meet(&verified, TRUSTED, !flipped, dir).await? else {
        bail!("not a new device");
    };
    let ticket = device.node.share_doc(fleet.doc.clone(), true).await?;
    let key = fleet.key.clone();
    let enrolment = hand_over(&verified, TRUSTED, dir, key, ticket, new_device).await?;
    fleet.write(&device, enrolment_record(enrolment)).await?;
    println!("trusted: wrote enrolment");

    let read = fleet.read_paired(&device).await?;
    fleet.store_progress(dir)?;
    print_view(&device, &read);
    finish(&device, rendezvous, TRUSTED_DONE_FILE, NEW_DONE_FILE).await
}

/// `account-pair-new`: a new device, created in a fresh `dir`, advertises
/// itself in `rendezvous` and is added to the account by the device that
/// finds it. `flipped`: this device shows the code.
pub async fn pair_new(dir: &Path, rendezvous: &Path, name: &str, flipped: bool) -> Result<()> {
    let device = Device::create(dir, "new").await?;
    let (bundle, _link) = pair_into(
        device.node.as_ref(),
        rendezvous,
        flipped,
        device_keys(dir)?,
        device.author.clone(),
    )
    .await?;

    write_secret(dir, ACCOUNT_FILE, &bundle.account.stored_form())?;
    crate::backup::store_received(dir, "new", bundle.backup_key.clone())?;
    write_secret(dir, ENROLMENT_FILE, &bundle.enrolment)?;
    let doc = device
        .node
        .join_doc(
            bundle.fleet_ticket,
            DownloadPolicy::NothingExcept {
                key_prefixes: Vec::new(),
            },
        )
        .await?;
    let mut fleet = Fleet {
        identity: bundle.account.public_keys().identity,
        recovery: bundle.account.public_keys().recovery,
        key: bundle.fleet_key,
        doc,
        kept: Vec::new(),
        last_sequence: None,
    };
    fleet.store_new(dir)?;
    println!("new: joined fleet");
    for record in [
        enrolment_record(bundle.enrolment),
        info_record(NEW_PLATFORM),
        name_record(device.device_id(), name),
    ] {
        fleet.write(&device, record).await?;
    }
    println!("new: wrote enrolment");

    let read = fleet.read_paired(&device).await?;
    fleet.store_progress(dir)?;
    print_view(&device, &read);
    finish(&device, rendezvous, NEW_DONE_FILE, TRUSTED_DONE_FILE).await
}

/// `account-pair-check`: the device in `dir`, already in an account, meets
/// another that is over a code, and learns which device it is. It finds the
/// other's advertisement in `rendezvous` (`finds`) or advertises itself, and
/// types the other's code (`types`) or shows its own.
pub async fn pair_check(dir: &Path, rendezvous: &Path, finds: bool, types: bool) -> Result<()> {
    let (who, mine, theirs) = if finds {
        ("finder", TRUSTED_DONE_FILE, NEW_DONE_FILE)
    } else {
        ("found", NEW_DONE_FILE, TRUSTED_DONE_FILE)
    };
    let device = Device::open(dir, who).await?;
    let (node, reach) = (device.node.as_ref(), Reach::Loopback);
    let verified = if finds {
        let (_, target) = find(rendezvous, who, reach).await?;
        dial(node, rendezvous, reach, who, target, !types).await?
    } else {
        await_dial(node, rendezvous, reach, who, !types, true).await?
    };
    let met = meet(&verified, who, !types, dir).await?;
    // Turning a device away is closing on it.
    drop(verified);
    ensure!(!matches!(met, Met::New(_)), "the other device is new");
    finish(&device, rendezvous, mine, theirs).await
}

// ─── pairing, on whichever node runs it ─────────────────────────────────────

/// The node a pairing runs on: a bare one, or the sync service's.
pub(crate) trait PairingNode {
    fn endpoint_id(&self) -> Vec<u8>;
    fn listen(&self, role: PairingRole) -> Result<Arc<PairingListener>>;
    async fn call(&self, target: PairingTarget) -> Result<Arc<PairingLink>>;
    async fn approach(&self, target: PairingTarget) -> Result<Arc<PairingLink>>;
    fn advertisement(&self, set_up: bool, kind: PairingDeviceKind) -> Result<PairingAdvertisement>;
    fn device_link(&self, set_up: bool, kind: PairingDeviceKind) -> Result<String>;
}

impl PairingNode for IrohNode {
    fn endpoint_id(&self) -> Vec<u8> {
        self.pairing_endpoint_id()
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

/// A pairing whose code has verified: the session, its stream, and the
/// link it rides on, which the caller holds until both sides are done:
/// closing it ends the session under the other side. On the side that was
/// dialled, the listener too: closing it closes its links.
pub(crate) struct Verified {
    pub(crate) session: Arc<PairingSession>,
    pub(crate) stream: Arc<PairingRunStream>,
    pub(crate) link: Arc<PairingLink>,
    pub(crate) _listener: Option<Arc<PairingListener>>,
}

/// The device whose advertisement (or, over the public network, link) is
/// in `rendezvous`: what it says about itself, read before dialling as a
/// client reads it to know which way the pairing goes, and where to dial
/// it.
pub(crate) async fn find(
    rendezvous: &Path,
    who: &str,
    reach: Reach,
) -> Result<(PairingDeviceClaims, PairingTarget)> {
    let (claims, target) = match reach {
        Reach::Loopback => {
            let advert =
                read_advert(&wait_for_within(rendezvous, ADVERT_FILE, reach.wait()).await?)?;
            let found = pairing_advertised_device(advert.txt.clone())?;
            let target = pairing_target_from_advertisement(
                advert.txt,
                vec![LOOPBACK_IP.to_owned()],
                advert.port,
            )?;
            (found.claims, target)
        }
        Reach::Public => {
            let link =
                String::from_utf8(wait_for_within(rendezvous, LINK_FILE, reach.wait()).await?)?;
            match pairing_parse_link(link.trim().to_owned())? {
                PairingParsedLink::Device { target, claims } => (claims, target),
                PairingParsedLink::Person { .. } => bail!("the link is a person's, not a device's"),
            }
        }
    };
    println!(
        "{who}: found set-up={} kind={}",
        set_up_word(claims.set_up),
        claims.kind.token()
    );
    Ok((claims, target))
}

/// Dials `target` and runs the code: this side shows it (`shows_code`, an
/// approach) or types the other side's (a call).
pub(crate) async fn dial(
    node: &impl PairingNode,
    rendezvous: &Path,
    reach: Reach,
    who: &str,
    target: PairingTarget,
    shows_code: bool,
) -> Result<Verified> {
    let (link, end) = if shows_code {
        let link = node.approach(target).await?;
        println!("{who}: approach accepted");
        let sheet = PairingDisplaySheet::open(PairingCredentials::Device, node.endpoint_id())?;
        show_code(rendezvous, &sheet)?;
        let end = display_run(who, &sheet, &link, reach.run_start_wait()).await?;
        (link, end)
    } else {
        let link = node.call(target).await?;
        println!("{who}: call accepted");
        let sheet = PairingTypeSheet::open(
            PairingCredentials::Device,
            node.endpoint_id(),
            link.peer_endpoint_id(),
        )?;
        let code = read_code(rendezvous, reach).await?;
        let end = type_run(who, &sheet, &link, code).await?;
        (link, end)
    };
    verified(end, link)
}

/// Advertises this device in `rendezvous`, saying whether it is `set_up`,
/// and runs the code with the first device to dial it: this side shows it
/// (`shows_code`, the dialler calls) or types the dialler's (it approaches).
pub(crate) async fn await_dial(
    node: &impl PairingNode,
    rendezvous: &Path,
    reach: Reach,
    who: &str,
    shows_code: bool,
    set_up: bool,
) -> Result<Verified> {
    let role = if shows_code {
        PairingRole::Display
    } else {
        PairingRole::Type
    };
    let listener = node.listen(role)?;
    leave_advert(rendezvous, node, set_up, reach)?;
    println!("{who}: advertising");
    let link = listener.next_link().await?;
    let end = if shows_code {
        println!("{who}: called");
        let sheet = PairingDisplaySheet::open(PairingCredentials::Device, node.endpoint_id())?;
        show_code(rendezvous, &sheet)?;
        display_run(who, &sheet, &link, reach.run_start_wait()).await?
    } else {
        println!("{who}: approached");
        let sheet = PairingTypeSheet::open(
            PairingCredentials::Device,
            node.endpoint_id(),
            link.peer_endpoint_id(),
        )?;
        let code = read_code(rendezvous, reach).await?;
        type_run(who, &sheet, &link, code).await?
    };
    Ok(Verified {
        _listener: Some(listener),
        ..verified(end, link)?
    })
}

/// What a device in the account met at the other end of a pairing.
pub(crate) enum Met {
    /// A new device, waiting for the bundle.
    New(Arc<PairingNewDevice>),
    /// Another device of the account, which now knows this one too.
    Checked,
    /// A device of another account, or one that turned this device away as
    /// such: neither takes the other's word.
    Stranger,
}

/// A device pairing's session on a side already in the account, whose
/// account and own enrolment `dir` keeps: finds out what the other device
/// is. The side that typed the code speaks first, so typing it
/// (`!shows_code`) this side opens with the opening.
pub(crate) async fn meet(
    verified: &Verified,
    who: &str,
    shows_code: bool,
    dir: &Path,
) -> Result<Met> {
    let Verified {
        session, stream, ..
    } = verified;
    let identity = PairingAccountKeys::from_stored(read(dir, ACCOUNT_FILE)?)?
        .public_keys()
        .identity;
    let this_device = || -> Result<Vec<u8>> {
        Ok(session.send_this_device(
            DeviceSyncKeys::from_stored(read(dir, DEVICE_SYNC_FILE)?)?,
            read(dir, ENROLMENT_FILE)?,
            identity.clone(),
        )?)
    };
    stream.allow_session_frames();
    let peer = stream.peer_endpoint_id();
    if !shows_code {
        stream.send(session.send_opening()?).await?;
        println!("{who}: sent opening");
    }
    // Waited for as long as a client waits: a fresh device makes its keys
    // (and stores them) before it sends them, which a slow device may not
    // manage within the loopback WAIT_MS.
    let wait = pairing_policy().run_timeout_ms;
    let first = stream.receive(wait).await?;
    let checked = match session.open_other_device(peer.clone(), first, identity.clone()) {
        Ok(PairingOtherDevice::New { device }) => {
            println!("{who}: opened device-keys");
            return Ok(Met::New(device));
        }
        Ok(PairingOtherDevice::Checked { device_id }) => {
            stream.send(this_device()?).await?;
            // The session's last frame: finished, so it arrives whatever is
            // closed next.
            stream.finish(wait).await?;
            Ok(device_id)
        }
        Ok(PairingOtherDevice::AlreadyIn) => {
            stream.send(this_device()?).await?;
            // The other device goes without a word if it isn't of this
            // account.
            let Ok(second) = stream.receive(wait).await else {
                println!("{who}: turned away");
                return Ok(Met::Stranger);
            };
            session.open_this_device(peer, second, identity.clone())
        }
        Err(error) => Err(error),
    };
    match checked {
        Ok(device_id) => {
            println!("{who}: checked device={}", hex(&device_id));
            Ok(Met::Checked)
        }
        Err(PairingFfiError::AddDeviceNotSignedByAccount) => {
            println!("{who}: refused another-account");
            Ok(Met::Stranger)
        }
        Err(error) => Err(error.into()),
    }
}

/// Add Device's session on the side in the account, once it has [`meet`] a
/// new device: sends it the bundle (the account and fleet keys and the fleet
/// document's `ticket`), returning the new device's enrolment for this side
/// to write into the fleet document.
pub(crate) async fn hand_over(
    verified: &Verified,
    who: &str,
    dir: &Path,
    fleet_key: Arc<FleetKey>,
    ticket: String,
    new_device: Arc<PairingNewDevice>,
) -> Result<Vec<u8>> {
    let Verified {
        session, stream, ..
    } = verified;
    let account = PairingAccountKeys::from_stored(read(dir, ACCOUNT_FILE)?)?;
    let sent = session.send_bundle(
        account.clone(),
        fleet_key,
        ticket,
        crate::backup::stored(dir)?,
        DeviceSyncKeys::from_stored(read(dir, DEVICE_SYNC_FILE)?)?,
        read(dir, ENROLMENT_FILE)?,
        new_device,
    )?;
    let added = open_device_enrolment(sent.enrolment.clone(), account.public_keys().identity)?;
    stream.send(sent.frame).await?;
    // The session's last frame from this side: finished, so it arrives
    // whatever is closed next.
    stream.finish(pairing_policy().run_timeout_ms).await?;
    println!("{who}: sent bundle");
    println!("{who}: added device={}", hex(&added.device_id));
    Ok(sent.enrolment)
}

/// Add Device's session on the side joining: sends its keys (`device`'s,
/// signed over its node's endpoint and the `author` it writes under) and
/// opens the
/// bundle, checked against this device. Showing the code
/// (`shows_code`), this side speaks once the other has opened.
pub(crate) async fn receive_bundle(
    verified: &Verified,
    node: &impl PairingNode,
    who: &str,
    shows_code: bool,
    device: Arc<PairingDeviceKeys>,
    author: Vec<u8>,
) -> Result<keys_ffi::PairingBundleReceived> {
    let Verified {
        session,
        stream,
        link,
        ..
    } = verified;
    stream.allow_session_frames();
    // Waited for as long as a client waits: a fresh dialler makes the
    // account before it opens, and the other side signs the bundle.
    let wait = pairing_policy().run_timeout_ms;
    if shows_code {
        session.open_opening(link.peer_endpoint_id(), stream.receive(wait).await?)?;
        println!("{who}: opened opening");
    }
    stream
        .send(session.send_device_keys(device.clone(), node.endpoint_id(), author.clone())?)
        .await?;
    println!("{who}: sent device-keys");
    let bundle = session.open_bundle(
        link.peer_endpoint_id(),
        stream.receive(wait).await?,
        device.public_keys(),
        node.endpoint_id(),
        author,
    )?;
    println!("{who}: opened bundle");
    println!("{who}: added by device={}", hex(&bundle.added_by));
    stream.finish(wait).await?;
    Ok(bundle)
}

/// Finds the device advertising itself in `rendezvous`, dials it and runs
/// the code, from a device already in the account. `flipped`: the other
/// device shows the code and this one types it.
pub(crate) async fn dial_found(
    node: &impl PairingNode,
    rendezvous: &Path,
    reach: Reach,
    flipped: bool,
) -> Result<Verified> {
    let (_, target) = find(rendezvous, TRUSTED, reach).await?;
    dial(node, rendezvous, reach, TRUSTED, target, !flipped).await
}

/// Add Device on the new device, which advertises itself: waits to be
/// dialled and opens the bundle. Returns it with the pairing, for the
/// caller to hold. `flipped`: this device shows the code.
pub(crate) async fn pair_into(
    node: &impl PairingNode,
    rendezvous: &Path,
    flipped: bool,
    device: Arc<PairingDeviceKeys>,
    author: Vec<u8>,
) -> Result<(keys_ffi::PairingBundleReceived, Verified)> {
    let verified = await_dial(node, rendezvous, Reach::Loopback, NEW, flipped, false).await?;
    let bundle = receive_bundle(&verified, node, NEW, flipped, device, author).await?;
    Ok((bundle, verified))
}

fn verified(end: RunEnd, link: Arc<PairingLink>) -> Result<Verified> {
    match end {
        RunEnd::Verified { session, stream } => Ok(Verified {
            session,
            stream,
            link,
            _listener: None,
        }),
        RunEnd::Failed | RunEnd::DeadEnd => bail!("the pairing didn't verify"),
    }
}

/// Says this side is done, and stays up until the other is, so the other
/// can still fetch what this one wrote.
async fn finish(device: &Device, rendezvous: &Path, mine: &str, theirs: &str) -> Result<()> {
    meet_done(rendezvous, mine, theirs).await?;
    device.node.shutdown().await?;
    println!("{}: done dir={}", device.name, device.dir.display());
    Ok(())
}

/// Leaves this side's `mine` in the rendezvous and waits for the other's
/// `theirs`.
pub(crate) async fn meet_done(rendezvous: &Path, mine: &str, theirs: &str) -> Result<()> {
    write_whole(rendezvous, mine, b"")?;
    wait_for(rendezvous, theirs).await?;
    Ok(())
}

// ─── the rendezvous ─────────────────────────────────────────────────────────

/// A device's local-network advertisement, as a browser resolves it.
struct Advert {
    port: u16,
    txt: Vec<PairingTxtEntry>,
}

/// Leaves where to dial this device: over the loopback its advertisement
/// (its port, then one `name value` line per TXT entry), over the public
/// network its link.
fn leave_advert(
    rendezvous: &Path,
    node: &impl PairingNode,
    set_up: bool,
    reach: Reach,
) -> Result<()> {
    let kind = if set_up { TRUSTED_KIND } else { NEW_KIND };
    if reach == Reach::Public {
        return write_whole(
            rendezvous,
            LINK_FILE,
            node.device_link(set_up, kind)?.as_bytes(),
        );
    }
    let advert = node.advertisement(set_up, kind)?;
    let mut text = format!("{}\n", advert.port);
    for entry in &advert.txt {
        writeln!(text, "{} {}", entry.key, entry.value)?;
    }
    write_whole(rendezvous, ADVERT_FILE, text.as_bytes())
}

fn read_advert(bytes: &[u8]) -> Result<Advert> {
    let mut lines = std::str::from_utf8(bytes)?.lines();
    let port = lines.next().context("an empty advert")?.parse()?;
    let txt = lines
        .map(|line| {
            let (key, value) = line.split_once(' ').context("an advert line")?;
            Ok(PairingTxtEntry {
                key: key.to_owned(),
                value: value.to_owned(),
            })
        })
        .collect::<Result<_>>()?;
    Ok(Advert { port, txt })
}

/// The person reads the code off the displaying side: left owner-only, never
/// printed.
fn show_code(rendezvous: &Path, sheet: &PairingDisplaySheet) -> Result<()> {
    let code = sheet.shown_code()?.context("the sheet shows no code")?;
    write_whole(rendezvous, CODE_FILE, code.as_bytes())
}

/// The person types the code they read.
async fn read_code(rendezvous: &Path, reach: Reach) -> Result<String> {
    Ok(String::from_utf8(
        wait_for_within(rendezvous, CODE_FILE, reach.wait()).await?,
    )?)
}

/// Waits for the other process to leave `name`.
pub(crate) async fn wait_for(rendezvous: &Path, name: &str) -> Result<Vec<u8>> {
    wait_for_within(rendezvous, name, SYNC_WAIT).await
}

/// Waits up to `wait` for the other process to leave `name`.
pub(crate) async fn wait_for_within(
    rendezvous: &Path,
    name: &str,
    wait: std::time::Duration,
) -> Result<Vec<u8>> {
    let path = rendezvous.join(name);
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        if path.exists() {
            return fs::read(&path).with_context(|| format!("reading {}", path.display()));
        }
        if tokio::time::Instant::now() >= deadline {
            bail!("the other device never left {name}");
        }
        tokio::time::sleep(SYNC_POLL).await;
    }
}

// ─── storage ────────────────────────────────────────────────────────────────

/// Writes an owner-only file whole: the contents are written aside, then
/// moved into place (over any older file), so a reader polling for the file
/// (the other process, at the rendezvous) never sees it half written.
pub(crate) fn write_whole(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let partial = format!("{name}{PARTIAL_SUFFIX}");
    let _ = fs::remove_file(dir.join(&partial));
    write_secret(dir, &partial, bytes)?;
    fs::rename(dir.join(&partial), dir.join(name)).with_context(|| format!("replacing {name}"))
}

/// The kept entries: each field length-prefixed.
pub(crate) fn encode_kept(kept: &[FleetEntryRecord]) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in kept {
        for field in [&entry.author, &entry.key, &entry.value] {
            let len = u32::try_from(field.len()).expect("a fleet entry is small");
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(field);
        }
    }
    out
}

fn decode_kept(mut bytes: &[u8]) -> Result<Vec<FleetEntryRecord>> {
    let mut kept = Vec::new();
    while !bytes.is_empty() {
        kept.push(FleetEntryRecord {
            author: take_field(&mut bytes)?,
            key: take_field(&mut bytes)?,
            value: take_field(&mut bytes)?,
        });
    }
    Ok(kept)
}

fn take_field(bytes: &mut &[u8]) -> Result<Vec<u8>> {
    let (len, rest) = bytes
        .split_first_chunk::<LENGTH_BYTES>()
        .context("a truncated kept-entries file")?;
    let len = usize::try_from(u32::from_be_bytes(*len))?;
    if rest.len() < len {
        bail!("a truncated kept-entries file");
    }
    let (field, rest) = rest.split_at(len);
    *bytes = rest;
    Ok(field.to_vec())
}
