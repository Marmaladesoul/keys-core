//! `account-removal-setup`, `account-remove`, `account-lost-or-stolen`,
//! `account-follow`, `account-removed-watch`, `account-removal-unlock` and
//! `account-removal-read`: Remove Device and Lost or Stolen end to end, one
//! device per keyhole process.
//!
//! A directory stands in for one device, as `account-pair-*` keeps it (its
//! stored keys, its node's identity and document store, and what it keeps
//! between fleet reads), plus the fleet epoch it has accepted and, for each
//! vault it holds, the vault document's write ticket, the keyfile and the
//! master password, one file each.
//!
//! The setup is by fiat, in one process: an account of four devices,
//! Alice, Bob, Carol and Dave, and three vaults, `shared` (all four
//! members), `mine` (Alice and Bob) and `bobs` (Bob alone). What runs after is the procedure, a process
//! per device, meeting through a rendezvous directory that stands in for
//! the devices finding each other: one device removes another, leaves a
//! ticket for the old fleet document there, and serves both documents until
//! each other device says it is done; the others follow the account to its
//! new document; the removed device reads that it was removed and stops.
//! The members of each vault the remover re-keys are those who may hold it
//! (its members and carried members) less the removed device: the user's
//! choice, which this script plays.
//!
//! Output is one `who: what` line per event, for scenarios to grep. Devices
//! and authors are named from a names file the setup leaves in each device
//! directory (test bookkeeping, not a device's store), so a removed device,
//! which has no name record left, is still named.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use keys_ffi::keys_iroh_sync::{DownloadPolicy, write_ticket_document};
use keys_ffi::{
    AccountFfiError, CheckedRecoveryCode, DeviceVaultKey, FleetKey, FleetReadResult,
    FleetRecordInput, FleetRemovalPlan, FleetRemovalRace, FollowedFleet, NewRecoveryCode,
    NewRecoveryCodeError, NewRecoveryCodeYes, PairingAccountKeys, RekeyedVaultInput,
    SealedFleetBatch, generate_keyfile, generate_pairing_account,
};

use crate::account::{
    ACCOUNT_FILE, DEVICE_VAULT_FILE, ENROLMENT_FILE, RECOVERY_CODE_FILE, describe_check, read,
    write_secret,
};
use crate::account_net::{SYNC_POLL, SYNC_WAIT, signed_epoch_records, unhex};
use crate::account_pair::{
    Device, FLEET_DOC_FILE, FLEET_IDENTITY_FILE, FLEET_KEPT_FILE, FLEET_KEY_FILE,
    FLEET_RECOVERY_FILE, FLEET_SEQUENCE_FILE, Fleet, device_keys, encode_kept, wait_for,
    wait_for_within, write_whole,
};
use crate::pairing::{hex, kebab};

/// The devices, by name.
const ALICE: &str = "alice";
const BOB: &str = "bob";
const CAROL: &str = "carol";
const DAVE: &str = "dave";
const DEVICES: [&str; 4] = [ALICE, BOB, CAROL, DAVE];

/// A vault of the account, and its first members.
struct Vault {
    name: &'static str,
    id: [u8; 16],
    members: &'static [&'static str],
}

const VAULTS: [Vault; 3] = [
    Vault {
        name: "shared",
        id: [0x7a; 16],
        members: &[ALICE, BOB, CAROL, DAVE],
    },
    Vault {
        name: "mine",
        id: [0x7c; 16],
        members: &[ALICE, BOB],
    },
    Vault {
        name: "bobs",
        id: [0x7d; 16],
        members: &[BOB],
    },
];
impl Vault {
    /// Its master password, as this setup chooses it.
    fn password(&self) -> Vec<u8> {
        format!("the {} password", self.name).into_bytes()
    }
}

/// A vault's first epoch, as this setup signs it.
pub(crate) const VAULT_FIRST_EPOCH: u64 = 1;

/// The id of this setup's vault named `name`, if it has one: for
/// `backup-write`.
pub(crate) fn fixture_vault_id(name: &str) -> Option<[u8; 16]> {
    VAULTS
        .iter()
        .find(|vault| vault.name == name)
        .map(|vault| vault.id)
}

/// The fleet epoch the device in `dir` accepted: 0, the account's first
/// document's, until it stores one.
pub(crate) fn accepted_epoch(dir: &Path) -> Result<u64> {
    if dir.join(FLEET_EPOCH_FILE).exists() {
        read_epoch(dir)
    } else {
        Ok(0)
    }
}

/// A device directory's files beyond what `account-pair-*` keeps.
const FLEET_EPOCH_FILE: &str = "fleet.epoch";
const NAMES_FILE: &str = "keyhole.names";
/// A held vault's files: `vault-<name>.ticket`, `vault-<name>.keyfile` and
/// `vault-<name>.password`.
const VAULT_FILE_PREFIX: &str = "vault-";
const TICKET_SUFFIX: &str = ".ticket";
const KEYFILE_SUFFIX: &str = ".keyfile";
const PASSWORD_SUFFIX: &str = ".password";
/// The new account encryption key a followed replacement signed, kept until
/// the new account keys are taken up, which must hold exactly it.
const AWAITED_ENCRYPTION_FILE: &str = "account.encryption.awaited";

/// A rendezvous directory's files.
const OLD_TICKET_FILE: &str = "old-fleet.ticket";
const LEAKED_KEY_FILE: &str = "leaked-fleet.key";
const LEAKED_TICKET_FILE: &str = "leaked-fleet.ticket";
const DONE_SUFFIX: &str = "-done";
/// What a done file holds: that the device is on the new document, or that
/// it stays on the old one until its user answers.
const MOVED: &[u8] = b"moved";
const STAYED: &[u8] = b"stayed";
/// A racing remover's files: that it has planned, and its old-document
/// ticket, `<who>-planned` and `old-fleet-<who>.ticket`.
const PLANNED_SUFFIX: &str = "-planned";
const RACER_TICKET_PREFIX: &str = "old-fleet-";

/// How long a device waits for another's whole run: each of its reads may
/// wait for a sync in turn.
const PEER_RUN_WAIT: Duration = Duration::from_secs(180);

/// A fleet epoch before any removal: the account's first document.
const FIRST_FLEET_EPOCH: u64 = 0;
/// What each device says about itself.
const PLATFORM: &str = "macos";
/// A record's timestamps, which these runs don't look at.
const SCRIPTED_TIME: u64 = 1;

fn nothing_downloaded() -> DownloadPolicy {
    DownloadPolicy::NothingExcept {
        key_prefixes: Vec::new(),
    }
}

fn now_micros() -> Result<u64> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("the clock is before the Unix epoch")?;
    u64::try_from(now.as_micros()).context("the clock is out of range")
}

fn vault_by_name(name: &str) -> Result<&'static Vault> {
    VAULTS
        .iter()
        .find(|vault| vault.name == name)
        .with_context(|| format!("no vault named {name}"))
}

fn vault_named(id: &[u8]) -> &'static str {
    VAULTS
        .iter()
        .find(|vault| vault.id == id)
        .map_or("unknown", |vault| vault.name)
}

/// What a device says about itself.
fn info_record() -> FleetRecordInput {
    FleetRecordInput::DeviceInfo {
        platform: PLATFORM.to_owned(),
        paired_at: SCRIPTED_TIME,
        last_seen: SCRIPTED_TIME,
    }
}

fn yes(flag: bool) -> &'static str {
    if flag { "yes" } else { "no" }
}

// ─── names ──────────────────────────────────────────────────────────────────

/// Each device's name, id and author, from the setup.
struct Names(Vec<(&'static str, Vec<u8>, Vec<u8>)>);

impl Names {
    fn of(devices: &[&Device]) -> Self {
        Self(
            devices
                .iter()
                .map(|d| (d.name, d.device_id().to_vec(), d.author.clone()))
                .collect(),
        )
    }

    fn store(&self, dir: &Path) -> Result<()> {
        let mut text = String::new();
        for (name, id, author) in &self.0 {
            writeln!(text, "{name} {} {}", hex(id), hex(author))?;
        }
        write_secret(dir, NAMES_FILE, text.as_bytes())
    }

    fn load(dir: &Path) -> Result<Self> {
        let text = String::from_utf8(read(dir, NAMES_FILE)?)?;
        let names = text
            .lines()
            .map(|line| {
                let mut words = line.split(' ');
                let (Some(name), Some(id), Some(author)) =
                    (words.next(), words.next(), words.next())
                else {
                    bail!("a names line: {line}");
                };
                let name = DEVICES
                    .into_iter()
                    .find(|known| *known == name)
                    .with_context(|| format!("an unknown device {name}"))?;
                Ok((name, unhex(id)?, unhex(author)?))
            })
            .collect::<Result<_>>()?;
        Ok(Self(names))
    }

    fn device(&self, id: &[u8]) -> &'static str {
        self.0
            .iter()
            .find(|(_, d, _)| d == id)
            .map_or("unknown", |(name, _, _)| name)
    }

    fn author(&self, author: &[u8]) -> &'static str {
        self.0
            .iter()
            .find(|(_, _, a)| a == author)
            .map_or("unknown", |(name, _, _)| name)
    }

    fn author_of(&self, id: &[u8]) -> Option<&[u8]> {
        self.0
            .iter()
            .find(|(_, d, _)| d == id)
            .map(|(_, _, author)| author.as_slice())
    }

    fn id(&self, name: &str) -> Result<Vec<u8>> {
        self.0
            .iter()
            .find(|(n, _, _)| *n == name)
            .map(|(_, id, _)| id.clone())
            .with_context(|| format!("no device named {name}"))
    }

    /// The device kept in `dir`, by its stored keys.
    async fn open(&self, dir: &Path) -> Result<Device> {
        let device = Device::open(dir, "unnamed").await?;
        let name = self.device(device.device_id());
        Ok(Device { name, ..device })
    }
}

/// The fleet as `who` reads it.
fn print_view(who: &str, read: &FleetReadResult, names: &Names, me: &[u8]) {
    let epoch = |epoch: Option<u64>| epoch.map_or_else(|| "none".to_owned(), |e| e.to_string());
    println!(
        "{who}: fleet epoch={} successor={}",
        epoch(read.epoch),
        epoch(read.successor_epoch)
    );
    for device in &read.devices {
        let id = &device.enrolment.device_id;
        println!(
            "{who}: device {} self={}",
            names.device(id),
            yes(id.as_slice() == me),
        );
    }
    for id in &read.removed {
        println!("{who}: removed {}", names.device(id));
    }
    if let Some(replacement) = &read.replacement {
        println!(
            "{who}: replacement authority={} epoch={} remover={} names-me={}",
            kebab(&format!("{:?}", replacement.authority)),
            replacement.epoch,
            names.device(&replacement.remover),
            yes(replacement.survivors.iter().any(|id| id.as_slice() == me)),
        );
    }
    for vault in &read.vaults {
        let mut members: Vec<&str> = vault
            .members
            .iter()
            .map(|member| names.device(&member.device_id))
            .collect();
        members.sort_unstable();
        println!(
            "{who}: vault {} epoch={} members={}",
            vault_named(&vault.vault_id),
            vault.epoch,
            members.join(","),
        );
        if !vault.carried.is_empty() {
            let mut carried: Vec<&str> = vault.carried.iter().map(|id| names.device(id)).collect();
            carried.sort_unstable();
            println!(
                "{who}: vault {} carried={}",
                vault_named(&vault.vault_id),
                carried.join(","),
            );
        }
    }
    for refusal in &read.refused {
        println!(
            "{who}: refused author={} reason={}",
            names.author(&refusal.author),
            kebab(&format!("{:?}", refusal.reason)),
        );
    }
}

// ─── a device's stores ──────────────────────────────────────────────────────

fn read_epoch(dir: &Path) -> Result<u64> {
    String::from_utf8(read(dir, FLEET_EPOCH_FILE)?)?
        .trim()
        .parse()
        .context("the stored fleet epoch")
}

/// Stores `fleet`, at fleet epoch `epoch`, in place of the device's fleet.
fn store_fleet(dir: &Path, fleet: &Fleet, epoch: u64) -> Result<()> {
    write_whole(dir, FLEET_IDENTITY_FILE, hex(&fleet.identity).as_bytes())?;
    write_whole(dir, FLEET_RECOVERY_FILE, hex(&fleet.recovery).as_bytes())?;
    write_whole(dir, FLEET_KEY_FILE, &fleet.key.stored_form())?;
    write_whole(dir, FLEET_DOC_FILE, fleet.doc.as_bytes())?;
    write_whole(dir, FLEET_KEPT_FILE, &encode_kept(&fleet.kept))?;
    let last = fleet.last_sequence.context("nothing was written")?;
    write_whole(dir, FLEET_SEQUENCE_FILE, last.to_string().as_bytes())?;
    write_whole(dir, FLEET_EPOCH_FILE, epoch.to_string().as_bytes())
}

fn vault_file(vault: &Vault, suffix: &str) -> String {
    format!("{VAULT_FILE_PREFIX}{}{suffix}", vault.name)
}

/// A vault this device holds, as it keeps it.
struct HeldVault {
    vault_id: Vec<u8>,
    ticket: Vec<u8>,
    keyfile: Vec<u8>,
    password: Vec<u8>,
}

/// Stores what this device holds of `vault`.
fn store_held(
    dir: &Path,
    vault: &Vault,
    ticket: &[u8],
    keyfile: &[u8],
    password: &[u8],
) -> Result<()> {
    write_whole(dir, &vault_file(vault, TICKET_SUFFIX), ticket)?;
    write_whole(dir, &vault_file(vault, KEYFILE_SUFFIX), keyfile)?;
    write_whole(dir, &vault_file(vault, PASSWORD_SUFFIX), password)
}

/// `vault`'s password, opened from `view` by the device `me` once unlocked.
/// The harness keeps what this gives in the device's folder, which stands in
/// for a key store. A client must not: it never stores a password opened this
/// way (see the seam's `open_password`).
fn open_password(
    view: &FleetReadResult,
    vault: &Vault,
    me: &Device,
    my_key: &Arc<DeviceVaultKey>,
) -> Result<Vec<u8>> {
    view.secrets
        .open_password(vault.id.to_vec(), me.sync_keys.clone(), my_key.clone())?
        .with_context(|| format!("{}: {}'s password hasn't arrived", me.name, vault.name))
}

/// The vaults this device holds, as it keeps them.
fn held(dir: &Path) -> Result<Vec<HeldVault>> {
    VAULTS
        .iter()
        .filter(|vault| dir.join(vault_file(vault, TICKET_SUFFIX)).exists())
        .map(|vault| {
            Ok(HeldVault {
                vault_id: vault.id.to_vec(),
                ticket: read(dir, &vault_file(vault, TICKET_SUFFIX))?,
                keyfile: read(dir, &vault_file(vault, KEYFILE_SUFFIX))?,
                password: read(dir, &vault_file(vault, PASSWORD_SUFFIX))?,
            })
        })
        .collect()
}

/// Writes `batch` into `fleet`'s document from `device`, and keeps its last
/// sequence.
async fn write_batch(device: &Device, fleet: &mut Fleet, batch: SealedFleetBatch) -> Result<()> {
    for entry in batch.entries {
        device
            .node
            .set_entry(fleet.doc.clone(), entry.key, entry.value)
            .await?;
    }
    if batch.last_sequence.is_some() {
        fleet.last_sequence = batch.last_sequence;
    }
    Ok(())
}

/// Reads until `done` holds of the read: what others wrote takes a moment
/// to sync across.
async fn read_until(
    device: &Device,
    fleet: &mut Fleet,
    names: &Names,
    what: &str,
    done: impl Fn(&FleetReadResult) -> bool,
) -> Result<FleetReadResult> {
    let deadline = tokio::time::Instant::now() + SYNC_WAIT;
    loop {
        let read = fleet.read(device).await?;
        if done(&read) {
            return Ok(read);
        }
        if tokio::time::Instant::now() >= deadline {
            print_view(device.name, &read, names, device.device_id());
            bail!("{}: never read {what}", device.name);
        }
        tokio::time::sleep(SYNC_POLL).await;
    }
}

/// Says this device is done, and stays up until `serving` is, so it can
/// still fetch what this one wrote.
async fn finish(device: &Device, rendezvous: &Path, serving: &str) -> Result<()> {
    finish_as(device, rendezvous, serving, MOVED).await
}

/// As [`finish`], saying where this device is left: [`MOVED`] or [`STAYED`].
async fn finish_as(
    device: &Device,
    rendezvous: &Path,
    serving: &str,
    outcome: &[u8],
) -> Result<()> {
    write_whole(
        rendezvous,
        &format!("{}{DONE_SUFFIX}", device.name),
        outcome,
    )?;
    wait_for_within(
        rendezvous,
        &format!("{serving}{DONE_SUFFIX}"),
        PEER_RUN_WAIT,
    )
    .await?;
    device.node.shutdown().await?;
    println!("{}: done", device.name);
    Ok(())
}

// ─── setup ──────────────────────────────────────────────────────────────────

/// A device holding the account identity key that turns on the others:
/// with it, it tombstones the devices named.
pub struct Thief<'a> {
    pub name: &'a str,
    pub tombstones: &'a [String],
}

/// `account-removal-setup`: an account of four devices, each kept in a
/// directory under `room`, and its two vaults, `shared`'s keyfile being
/// `shared_keyfile` (its contents, any keyfile format), and the account's
/// recovery code kept in `room` (the user's, on no device). Every device
/// reads the whole fleet before the run ends. `thief`: once that is done, a
/// device tombstones others with the account identity key, and every device
/// reads that too.
pub async fn setup(room: &Path, shared_keyfile: &Path, thief: Option<&Thief<'_>>) -> Result<()> {
    let mut devices = Vec::new();
    for name in DEVICES {
        devices.push(Device::create(&room.join(name), name).await?);
    }
    let names = Names::of(&devices.iter().collect::<Vec<_>>());
    let account = generate_pairing_account()?;
    write_secret(
        room,
        RECOVERY_CODE_FILE,
        account.recovery_secret.recovery_code().as_bytes(),
    )?;
    let identity = account.keys.public_keys().identity;
    let alice = &devices[0];
    let doc = alice.node.create_doc().await?;
    let key = FleetKey::generate()?;
    let ticket = alice.node.share_doc(doc.clone(), true).await?;

    let mut fleets = Vec::new();
    for device in &devices {
        if device.name != ALICE {
            device
                .node
                .join_doc(ticket.clone(), nothing_downloaded())
                .await?;
        }
        write_secret(&device.dir, ACCOUNT_FILE, &account.keys.stored_form())?;
        crate::backup::store_new(&device.dir, &account.recovery_secret, account.keys.clone())?;
        names.store(&device.dir)?;
        let enrolment = account.keys.enrol_device(
            device_keys(&device.dir)?,
            device.node.pairing_endpoint_id(),
            device.author.clone(),
        )?;
        write_secret(&device.dir, ENROLMENT_FILE, &enrolment)?;
        let mut fleet = Fleet {
            identity: identity.clone(),
            recovery: account.keys.public_keys().recovery,
            key: key.clone(),
            doc: doc.clone(),
            kept: Vec::new(),
            last_sequence: None,
        };
        fleet.store_new(&device.dir)?;
        for record in [
            FleetRecordInput::Enrolment { enrolment },
            info_record(),
            FleetRecordInput::DeviceName {
                device_id: device.device_id().to_vec(),
                name: device.name.to_owned(),
            },
        ] {
            fleet.write(device, record).await?;
        }
        fleets.push(fleet);
    }

    let all_named = |read: &FleetReadResult| {
        read.devices.len() == DEVICES.len()
            && read
                .devices
                .iter()
                .all(|d| d.name.is_some() && d.info.is_some())
    };
    read_until(alice, &mut fleets[0], &names, "every device", all_named).await?;
    create_vaults(&devices, &mut fleets, &names, &account.keys, shared_keyfile).await?;

    // Each device reads every vault's members, and the others open and keep
    // their secrets.
    let settled = |read: &FleetReadResult| {
        all_named(read)
            && VAULTS.iter().all(|vault| {
                read.vaults
                    .iter()
                    .any(|v| v.vault_id == vault.id && v.members.len() == vault.members.len())
            })
    };
    for (device, fleet) in devices.iter().zip(fleets.iter_mut()) {
        let vault_key = DeviceVaultKey::from_stored(read(&device.dir, DEVICE_VAULT_FILE)?)?;
        // The creator keeps the keyfile it made; the other members open theirs.
        let opens = |v: &&Vault| v.members.contains(&device.name) && v.members[0] != device.name;
        let view = read_until(device, fleet, &names, "the vaults' members", |read| {
            settled(read)
                && VAULTS
                    .iter()
                    .filter(opens)
                    .all(|vault| open_password(read, vault, device, &vault_key).is_ok())
        })
        .await?;
        for vault in VAULTS.iter().filter(opens) {
            open_and_keep(&view, vault, device, &vault_key)?;
        }
        store_fleet(&device.dir, fleet, FIRST_FLEET_EPOCH)?;
        print_view(device.name, &view, &names, device.device_id());
    }
    if let Some(thief) = thief {
        tombstone_by(thief, &devices, &mut fleets, &names, &account.keys).await?;
    }
    for device in &devices {
        device.node.shutdown().await?;
    }
    println!("setup: done");
    Ok(())
}

/// Opens what `device` was sealed of `vault`, and keeps it in its directory.
fn open_and_keep(
    view: &FleetReadResult,
    vault: &Vault,
    device: &Device,
    vault_key: &Arc<DeviceVaultKey>,
) -> Result<()> {
    let ticket = view
        .secrets
        .open_ticket(vault.id.to_vec(), device.sync_keys.clone())?;
    let keyfile_key = view.secrets.open_keyfile_key(
        vault.id.to_vec(),
        device.sync_keys.clone(),
        vault_key.clone(),
    )?;
    let password = open_password(view, vault, device, vault_key)?;
    store_held(&device.dir, vault, &ticket, &keyfile_key, &password)
}

/// `thief` tombstones the devices it names with the account identity key,
/// and every device reads that.
async fn tombstone_by(
    thief: &Thief<'_>,
    devices: &[Device],
    fleets: &mut [Fleet],
    names: &Names,
    account: &PairingAccountKeys,
) -> Result<()> {
    let at = DEVICES
        .iter()
        .position(|device| *device == thief.name)
        .context("the thief isn't one of the devices")?;
    let tombstoned = thief
        .tombstones
        .iter()
        .map(|name| names.id(name))
        .collect::<Result<Vec<_>>>()?;
    for id in &tombstoned {
        let tombstone = account.sign_device_tombstone(id.clone())?;
        fleets[at]
            .write(&devices[at], FleetRecordInput::Tombstone { tombstone })
            .await?;
    }
    for (device, fleet) in devices.iter().zip(fleets.iter_mut()) {
        let view = read_until(device, fleet, names, "the thief's tombstones", |read| {
            tombstoned.iter().all(|id| read.removed.contains(id))
        })
        .await?;
        store_fleet(&device.dir, fleet, FIRST_FLEET_EPOCH)?;
        print_view(device.name, &view, names, device.device_id());
    }
    println!(
        "setup: {} tombstoned {}",
        thief.name,
        thief.tombstones.join(",")
    );
    Ok(())
}

/// Each vault's first member creates it, keeping the keyfile it made and the
/// password, and seals each other member its secrets, so `bobs` is known to
/// Bob alone.
async fn create_vaults(
    devices: &[Device],
    fleets: &mut [Fleet],
    names: &Names,
    account: &PairingAccountKeys,
    shared_keyfile: &Path,
) -> Result<()> {
    for vault in &VAULTS {
        let at = creator(vault)?;
        let (creator, fleet) = (&devices[at], &mut fleets[at]);
        let vault_doc = creator.node.create_doc().await?;
        let vault_ticket = creator.node.share_doc(vault_doc.clone(), true).await?;
        let keyfile = if vault.name == VAULTS[0].name {
            std::fs::read(shared_keyfile)
                .with_context(|| format!("reading {}", shared_keyfile.display()))?
        } else {
            generate_keyfile()?
        };
        let vault_key = DeviceVaultKey::from_stored(read(&creator.dir, DEVICE_VAULT_FILE)?)?;
        let signed = account.sign_vault_epoch(
            vault.id.to_vec(),
            vault_ticket.clone().into_bytes(),
            VAULT_FIRST_EPOCH,
            keyfile.clone(),
            vault.password(),
            read(&creator.dir, ENROLMENT_FILE)?,
        )?;
        for record in signed_epoch_records(signed) {
            fleet.write(creator, record).await?;
        }
        store_held(
            &creator.dir,
            vault,
            vault_ticket.as_bytes(),
            &keyfile,
            &vault.password(),
        )?;
        let view = read_until(creator, fleet, names, vault.name, |view| {
            view.vaults.iter().any(|v| v.vault_id == vault.id)
        })
        .await?;
        for member in &vault.members[1..] {
            let secrets = view.secrets.seal_for(
                vault.id.to_vec(),
                names.id(member)?,
                creator.sync_keys.clone(),
                vault_key.clone(),
                vault_ticket.as_bytes().to_vec(),
            )?;
            fleet
                .write(creator, FleetRecordInput::VaultSecrets { secrets })
                .await?;
        }
    }
    Ok(())
}

/// Where in [`DEVICES`] the device that creates `vault` is: its first member.
fn creator(vault: &Vault) -> Result<usize> {
    DEVICES
        .iter()
        .position(|device| *device == vault.members[0])
        .with_context(|| format!("{} has no creator", vault.name))
}

// ─── removing ───────────────────────────────────────────────────────────────

/// Every vault `removed` may hold in `read`, re-keyed by `me`: a new
/// document and keyfile each, for its members and carried members less the
/// removed device.
async fn rekey(
    me: &Device,
    read: &FleetReadResult,
    removed: &[u8],
    written_off: &[Vec<u8>],
    held: &[HeldVault],
) -> Result<Vec<RekeyedVaultInput>> {
    let mut rekeyed = Vec::new();
    for vault_id in read.succession.vaults_to_rekey(removed.to_vec())? {
        if written_off.contains(&vault_id) {
            continue;
        }
        let current = read
            .vaults
            .iter()
            .find(|v| v.vault_id == vault_id)
            .context("a vault to re-key that isn't in the read")?;
        let here = current_held(held, &vault_id)?;
        let doc = me.node.create_doc().await?;
        rekeyed.push(RekeyedVaultInput {
            current_ticket: here.ticket.clone(),
            current_keyfile: here.keyfile.clone(),
            vault_id,
            ticket: me.node.share_doc(doc, true).await?.into_bytes(),
            keyfile: generate_keyfile()?,
            password: here.password.clone(),
            members: current
                .members
                .iter()
                .map(|member| &member.device_id)
                .chain(&current.carried)
                .filter(|id| id.as_slice() != removed)
                .cloned()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
        });
    }
    Ok(rekeyed)
}

/// How `account-remove` runs, beyond which device it removes.
pub struct RemoveOptions<'a> {
    /// Where it leaves a ticket for the old document.
    pub rendezvous: &'a Path,
    /// The devices whose runs it serves both documents until.
    pub awaiting: &'a [String],
    /// Also leave the new document's key and ticket there, for a removed
    /// device that has them anyway.
    pub leak: bool,
    /// Another device removing a device from the same document at once: the
    /// two plan before either reads the other's entries, then each reads the
    /// old document until it is told what the other removed.
    pub race_with: Option<&'a str>,
    /// Vaults, by name, to write off rather than re-key: the user's
    /// confirmation that each was only on the removed device.
    pub written_off: &'a [String],
}

/// `account-remove`: the device kept in `dir` removes the device named
/// `removed`, then serves the old and new fleet documents (leaving a ticket
/// for the old one in the rendezvous) until each awaited device is done. A
/// refused removal is reported, and nothing is written.
pub async fn remove(dir: &Path, removed: &str, options: &RemoveOptions<'_>) -> Result<()> {
    let names = Names::load(dir)?;
    let me = names.open(dir).await?;
    let who = me.name;
    let account = PairingAccountKeys::from_stored(read(dir, ACCOUNT_FILE)?)?;
    let mut old = Fleet::open(dir)?;
    old.open_doc(&me).await?;
    let old_read = old.read(&me).await?;
    let removed_id = names.id(removed)?;
    let written_off = options
        .written_off
        .iter()
        .map(|name| Ok(vault_by_name(name)?.id.to_vec()))
        .collect::<Result<Vec<_>>>()?;

    let held_before = held(dir)?;
    let rekeyed = rekey(&me, &old_read, &removed_id, &written_off, &held_before).await?;

    let new_key = FleetKey::generate()?;
    let new_doc = me.node.create_doc().await?;
    let new_ticket = me.node.share_doc(new_doc.clone(), true).await?;
    let rekeyed_held = RekeyedHeld::of(&rekeyed);
    let plan = match old_read.succession.plan_removal(
        read_epoch(dir)?,
        removed_id,
        me.sync_keys.clone(),
        account,
        new_key.clone(),
        new_ticket.clone().into_bytes(),
        rekeyed,
        written_off,
    ) {
        Ok(plan) => plan,
        Err(error) => return refused(&me, &error).await,
    };
    if let Some(other) = options.race_with {
        both_planned(options.rendezvous, who, other).await?;
    }

    // The new document first, whole; then this device's own word in it;
    // then, with the new fleet and the re-keyed vaults kept, the old
    // document's keys, successor and tombstone.
    let mut new = Fleet {
        identity: old.identity.clone(),
        recovery: old.recovery.clone(),
        key: new_key.clone(),
        doc: new_doc,
        kept: Vec::new(),
        last_sequence: None,
    };
    write_batch(&me, &mut new, plan.seal_new_doc(None, now_micros()?)?).await?;
    let new_read = new.read(&me).await?;
    let carried = old_read.succession.carry_over(
        new_read.succession.clone(),
        me.sync_keys.clone(),
        new.last_sequence,
        now_micros()?,
    )?;
    write_batch(&me, &mut new, carried).await?;
    // The device moves over (what it holds of each re-keyed vault, and the
    // fleet document it reads) only once the tombstone is in: a removal that
    // stops before then is planned again from the old document. keyhole
    // doesn't drive that retry; the plan's unit tests do.
    let old_batch = plan.seal_old_doc(old.last_sequence, now_micros()?)?;
    write_batch(&me, &mut old, old_batch).await?;
    rekeyed_held.store(dir, who)?;
    for name in options.written_off {
        println!("{who}: wrote off {name}");
    }
    println!("{who}: removed {removed} epoch={}", plan.epoch());
    let view = new.read(&me).await?;
    store_fleet(dir, &new, plan.epoch())?;
    print_view(who, &view, &names, me.device_id());
    if let Some(other) = options.race_with {
        return race(&me, &mut old, &plan, &names, options.rendezvous, other).await;
    }
    let leaked = options.leak.then_some((&new_key, new_ticket.as_str()));
    serve(
        &me,
        dir,
        &old,
        &mut new,
        plan.epoch(),
        &names,
        options,
        leaked,
    )
    .await
}

/// The vaults `vault_ids`, re-keyed by `me`: a new document and keyfile
/// each, sealed to those of its members (as the setup made them) that
/// remain, `remaining`, by name: the user's choice, which this script plays,
/// never read from the fleet.
async fn rekey_for(
    me: &Device,
    vault_ids: &BTreeSet<Vec<u8>>,
    remaining: &[&str],
    names: &Names,
    held: &[HeldVault],
) -> Result<Vec<RekeyedVaultInput>> {
    let mut rekeyed = Vec::new();
    for vault_id in vault_ids {
        let vault = VAULTS
            .iter()
            .find(|v| v.id == vault_id.as_slice())
            .context("a vault to re-key this script doesn't know")?;
        let here = current_held(held, vault_id)?;
        let doc = me.node.create_doc().await?;
        rekeyed.push(RekeyedVaultInput {
            current_ticket: here.ticket.clone(),
            current_keyfile: here.keyfile.clone(),
            vault_id: vault_id.clone(),
            ticket: me.node.share_doc(doc, true).await?.into_bytes(),
            keyfile: generate_keyfile()?,
            password: here.password.clone(),
            members: vault
                .members
                .iter()
                .filter(|member| remaining.contains(member))
                .map(|member| names.id(member))
                .collect::<Result<_>>()?,
        });
    }
    Ok(rekeyed)
}

/// What this device holds of `vault_id` now: the write ticket of the
/// document it syncs the vault on and the keyfile, from which it proves the
/// vault's move, and the password.
fn current_held<'a>(held: &'a [HeldVault], vault_id: &[u8]) -> Result<&'a HeldVault> {
    held.iter()
        .find(|vault| vault.vault_id == vault_id)
        .context("a vault to re-key isn't held here; switch it onto this device first")
}

/// The re-keyed vaults as this device then holds them, kept from the plan's
/// inputs to store once the old document's entries are written.
struct RekeyedHeld(Vec<HeldVault>);

impl RekeyedHeld {
    fn of(rekeyed: &[RekeyedVaultInput]) -> Self {
        Self(
            rekeyed
                .iter()
                .map(|v| HeldVault {
                    vault_id: v.vault_id.clone(),
                    ticket: v.ticket.clone(),
                    keyfile: v.keyfile.clone(),
                    password: v.password.clone(),
                })
                .collect(),
        )
    }

    /// Stores each as the vault this device now holds, saying so.
    fn store(&self, dir: &Path, who: &str) -> Result<()> {
        for held in &self.0 {
            let vault = VAULTS
                .iter()
                .find(|v| v.id == held.vault_id.as_slice())
                .context("a re-keyed vault this script doesn't know")?;
            store_held(dir, vault, &held.ticket, &held.keyfile, &held.password)?;
            println!("{who}: re-keyed {}", vault.name);
        }
        Ok(())
    }
}

/// How `account-lost-or-stolen` runs.
pub struct LostOptions<'a> {
    /// The devices that remain besides the one running it, by name: the
    /// user's choice. Every other device is removed.
    pub keep: &'a [String],
    /// The file holding the recovery code, as the user types it; without
    /// one, the old identity key signs the replacement.
    pub recovery_code: Option<&'a Path>,
    /// Changes the recovery code too, leaving the new one in this file: the
    /// paper the person writes it on, and types it back from.
    pub new_recovery_code: Option<&'a Path>,
    /// Where it leaves a ticket for the old document.
    pub rendezvous: &'a Path,
    /// The devices whose runs it serves both documents until.
    pub awaiting: &'a [String],
}

/// `account-lost-or-stolen`: the device kept in `dir` replaces the account's
/// identity and encryption keys under the recovery code (or, without one,
/// the old identity key), keeping the
/// devices `keep` and removing every other: it re-keys every vault a
/// removed device may hold and every vault it holds, moves the account to a
/// new fleet document read as the new identity's, and carries its own word
/// over; then serves both documents until each awaited device is done, as
/// `account-remove` does. With a new recovery code, it changes that too, and
/// a device whose user must answer first stays behind. A refused replacement
/// is reported, and nothing is written.
#[allow(clippy::too_many_lines)] // one scripted story, told in order
pub async fn lost_or_stolen(dir: &Path, options: &LostOptions<'_>) -> Result<()> {
    let names = Names::load(dir)?;
    let me = names.open(dir).await?;
    let who = me.name;
    let account = PairingAccountKeys::from_stored(read(dir, ACCOUNT_FILE)?)?;
    let recovery_code = options
        .recovery_code
        .map(|path| {
            String::from_utf8(std::fs::read(path).context("reading the recovery code")?)
                .context("the recovery code")
        })
        .transpose()?;
    let mut old = Fleet::open(dir)?;
    old.open_doc(&me).await?;
    let old_read = old.read(&me).await?;
    let survivors = options
        .keep
        .iter()
        .map(|name| names.id(name))
        .collect::<Result<Vec<_>>>()?;

    // Every vault this device holds, by its own record: the old identity key
    // may have tombstoned it, so the read doesn't show what it holds.
    let held_before = held(dir)?;
    let to_rekey: BTreeSet<Vec<u8>> = held_before
        .iter()
        .map(|vault| vault.vault_id.clone())
        .collect();
    let mut remaining: Vec<&str> = options.keep.iter().map(String::as_str).collect();
    remaining.push(who);
    let rekeyed = rekey_for(&me, &to_rekey, &remaining, &names, &held_before).await?;
    let rekeyed_held = RekeyedHeld::of(&rekeyed);

    // A run stopped part way isn't resumed here (the plan's unit tests
    // drive that): the new account keys are stored once the old document's
    // entries are written.
    let new_code = options
        .new_recovery_code
        .map(|paper| write_down(who, paper))
        .transpose()?;
    let new_account = match &new_code {
        Some(new_code) => new_code.new_account(),
        None => account.replaced()?,
    };
    let new_key = FleetKey::generate()?;
    let new_doc = me.node.create_doc().await?;
    let new_ticket = me.node.share_doc(new_doc.clone(), true).await?.into_bytes();
    let my_enrolment = read(dir, ENROLMENT_FILE)?;
    let planned = match new_code {
        Some(new_code) => old_read.succession.plan_new_recovery_code(
            me.sync_keys.clone(),
            my_enrolment,
            account,
            recovery_code,
            new_code,
            survivors,
            new_key.clone(),
            new_ticket,
            rekeyed,
        ),
        None => old_read.succession.plan_lost_or_stolen(
            me.sync_keys.clone(),
            my_enrolment,
            account,
            recovery_code,
            crate::backup::stored(dir)?,
            new_account.clone(),
            survivors,
            new_key.clone(),
            new_ticket,
            rekeyed,
        ),
    };
    let plan = match planned {
        Ok(plan) => plan,
        Err(error) => return refused(&me, &error).await,
    };

    for vault in plan.left_out() {
        let mut held_by: Vec<&str> = vault.held_by.iter().map(|id| names.device(id)).collect();
        held_by.sort_unstable();
        println!(
            "{who}: leaves out {} held-by={}",
            vault_named(&vault.vault_id),
            held_by.join(",")
        );
    }

    let new_public = new_account.public_keys();
    let mut new = Fleet {
        identity: new_public.identity,
        recovery: new_public.recovery,
        key: new_key,
        doc: new_doc,
        kept: Vec::new(),
        last_sequence: None,
    };
    write_batch(&me, &mut new, plan.seal_new_doc(None, now_micros()?)?).await?;
    let new_read = new.read(&me).await?;
    let carried = old_read.succession.carry_over(
        new_read.succession.clone(),
        me.sync_keys.clone(),
        new.last_sequence,
        now_micros()?,
    )?;
    write_batch(&me, &mut new, carried).await?;
    let me_id = me.device_id().to_vec();
    if old_read.removed.contains(&me_id) {
        // A device the old identity key tombstoned has no word of its own
        // in the old document to carry over: it says what it is afresh.
        new.write(&me, info_record()).await?;
    }
    let old_batch = plan.seal_old_doc(old.last_sequence, now_micros()?)?;
    write_batch(&me, &mut old, old_batch).await?;
    match plan.new_backup_key() {
        Some(key) => crate::backup::renew(dir, who, &key)?,
        None => crate::backup::carry(dir, who, &plan.replacement(), &new.recovery)?,
    }
    write_whole(dir, ACCOUNT_FILE, &new_account.stored_form())?;
    rekeyed_held.store(dir, who)?;
    let mut removed: Vec<&str> = old_read
        .devices
        .iter()
        .map(|device| names.device(&device.enrolment.device_id))
        .filter(|name| *name != who && !options.keep.iter().any(|kept| kept == name))
        .collect();
    removed.sort_unstable();
    println!(
        "{who}: replaced the account keys epoch={} removed={}",
        plan.epoch(),
        removed.join(",")
    );
    let view = new.read(&me).await?;
    store_fleet(dir, &new, plan.epoch())?;
    print_view(who, &view, &names, &me_id);
    let serving = RemoveOptions {
        rendezvous: options.rendezvous,
        awaiting: options.awaiting,
        leak: false,
        race_with: None,
        written_off: &[],
    };
    serve(
        &me,
        dir,
        &old,
        &mut new,
        plan.epoch(),
        &names,
        &serving,
        None,
    )
    .await
}

/// Makes a new recovery code, leaves it on `paper` and types it back from
/// there, as the person changing the code does.
pub(crate) fn write_down(who: &str, paper: &Path) -> Result<Arc<CheckedRecoveryCode>> {
    let new = NewRecoveryCode::make()?;
    let (Some(dir), Some(name)) = (paper.parent(), paper.file_name().and_then(|n| n.to_str()))
    else {
        bail!("--new-recovery-code must name a file");
    };
    write_secret(dir, name, new.recovery_code().as_bytes())?;
    let checked = new.typed_back(crate::backup::read_code(paper)?)?;
    println!("{who}: new recovery code typed back");
    Ok(checked)
}

/// Takes up the replacement account keys sealed for this device in `view`,
/// read as the account `fleet` names, with the new encryption key the
/// replacement signed (kept since it was followed), and stores them in
/// place of the old: whether any opened.
fn take_up(
    dir: &Path,
    me: &Device,
    view: &FleetReadResult,
    fleet: &Fleet,
    vault_key: &Arc<DeviceVaultKey>,
) -> Result<bool> {
    let Some(keys) = view.succession.take_up_account_keys(
        me.sync_keys.clone(),
        vault_key.clone(),
        fleet.identity.clone(),
        read(dir, AWAITED_ENCRYPTION_FILE)?,
        fleet.recovery.clone(),
    )?
    else {
        return Ok(false);
    };
    write_whole(dir, ACCOUNT_FILE, &keys.stored_form())?;
    std::fs::remove_file(dir.join(AWAITED_ENCRYPTION_FILE))
        .context("delete the awaited encryption key")?;
    println!("{}: took up the account keys", me.name);
    Ok(true)
}

/// A removal refused, said so: nothing was written.
async fn refused(me: &Device, error: &AccountFfiError) -> Result<()> {
    println!(
        "{}: removal refused reason={}",
        me.name,
        kebab(&format!("{error:?}"))
    );
    me.node.shutdown().await?;
    Ok(())
}

/// Says this racing remover has planned, and waits until `other` has too,
/// so neither reads the other's entries before planning.
async fn both_planned(rendezvous: &Path, who: &str, other: &str) -> Result<()> {
    write_whole(rendezvous, &format!("{who}{PLANNED_SUFFIX}"), b"")?;
    wait_for_within(
        rendezvous,
        &format!("{other}{PLANNED_SUFFIX}"),
        PEER_RUN_WAIT,
    )
    .await?;
    Ok(())
}

/// Serves both fleet documents, leaving a ticket for the old one in the
/// rendezvous (and the new one's key and ticket, if `leaked`), until each
/// awaited device is done, then reads what they wrote into the new one:
/// each remaining device's own word and, given the document, a removed
/// device's writes, refused.
#[allow(clippy::too_many_arguments)]
async fn serve(
    me: &Device,
    dir: &Path,
    old: &Fleet,
    new: &mut Fleet,
    epoch: u64,
    names: &Names,
    options: &RemoveOptions<'_>,
    leaked: Option<(&Arc<FleetKey>, &str)>,
) -> Result<()> {
    let who = me.name;
    let rendezvous = options.rendezvous;
    let old_ticket = me.node.share_doc(old.doc.clone(), true).await?;
    write_whole(rendezvous, OLD_TICKET_FILE, old_ticket.as_bytes())?;
    if let Some((key, ticket)) = leaked {
        write_whole(rendezvous, LEAKED_KEY_FILE, &key.stored_form())?;
        write_whole(rendezvous, LEAKED_TICKET_FILE, ticket.as_bytes())?;
    }
    let mut awaited = Vec::new();
    for other in options.awaiting {
        let done =
            wait_for_within(rendezvous, &format!("{other}{DONE_SUFFIX}"), PEER_RUN_WAIT).await?;
        // One that stayed has no word in the new document to wait for.
        if done != STAYED {
            awaited.push(names.id(other)?);
        }
    }
    let view = read_until(me, new, names, "the others' writes", |view| {
        awaited.iter().all(
            |id| match view.devices.iter().find(|d| d.enrolment.device_id == *id) {
                Some(device) => device.info.is_some(),
                None => {
                    leaked.is_none()
                        || view
                            .refused
                            .iter()
                            .any(|r| Some(r.author.as_slice()) == names.author_of(id))
                }
            },
        )
    })
    .await?;
    store_fleet(dir, new, epoch)?;
    print_view(who, &view, names, me.device_id());
    write_whole(rendezvous, &format!("{who}{DONE_SUFFIX}"), b"")?;
    me.node.shutdown().await?;
    println!("{who}: done");
    Ok(())
}

/// Two removals from one document at once, on one of the devices running
/// them: it reads the old document, with the other device's entries, until
/// it is told what the other removal removed, and says so.
async fn race(
    me: &Device,
    old: &mut Fleet,
    plan: &FleetRemovalPlan,
    names: &Names,
    rendezvous: &Path,
    other: &str,
) -> Result<()> {
    let who = me.name;
    let ticket = me.node.share_doc(old.doc.clone(), true).await?;
    write_whole(
        rendezvous,
        &format!("{RACER_TICKET_PREFIX}{who}{TICKET_SUFFIX}"),
        ticket.as_bytes(),
    )?;
    let theirs = String::from_utf8(
        wait_for_within(
            rendezvous,
            &format!("{RACER_TICKET_PREFIX}{other}{TICKET_SUFFIX}"),
            PEER_RUN_WAIT,
        )
        .await?,
    )?;
    if me.node.join_doc(theirs, nothing_downloaded()).await? != old.doc {
        bail!("{who}: the other remover's ticket is for another document");
    }
    let view = read_until(me, old, names, "the other removal", |view| {
        matches!(
            plan.raced(view.succession.clone()),
            Ok(Some(FleetRemovalRace::AlsoRemoved { .. }))
        )
    })
    .await?;
    let Some(FleetRemovalRace::AlsoRemoved { devices }) = plan.raced(view.succession)? else {
        bail!("{who}: the race went unread");
    };
    let mut also: Vec<&str> = devices.iter().map(|id| names.device(id)).collect();
    also.sort_unstable();
    println!("{who}: removal raced also-removed={}", also.join(","));
    finish(me, rendezvous, other).await
}

// ─── following ──────────────────────────────────────────────────────────────

/// Joins the old fleet document again through the ticket the device running
/// the removal left in `rendezvous`.
async fn rejoin_old(device: &Device, fleet: &Fleet, rendezvous: &Path) -> Result<()> {
    let ticket =
        String::from_utf8(wait_for_within(rendezvous, OLD_TICKET_FILE, PEER_RUN_WAIT).await?)?;
    let doc = device.node.join_doc(ticket, nothing_downloaded()).await?;
    if doc != fleet.doc {
        bail!(
            "{}: the old fleet ticket is for another document",
            device.name
        );
    }
    Ok(())
}

/// How `account-follow` runs.
pub struct FollowOptions<'a> {
    /// Where the device running the move left a ticket for the old document.
    pub rendezvous: &'a Path,
    /// The device running the move, by name.
    pub serving: &'a str,
    /// Without its vault key, as a locked device follows.
    pub locked: bool,
    /// Vaults, by name, that the new document no longer has.
    pub written_off: &'a [String],
    /// The file the new recovery code is on, as the user types it here: the
    /// yes to a change of the code.
    pub new_recovery_code: Option<&'a Path>,
    /// Waits to be asked about a change of the recovery code rather than for
    /// a move it can follow, and stays.
    pub asks: bool,
}

/// `account-follow`: the device kept in `dir` reads the old fleet document
/// (through the ticket in `rendezvous`) until it names a successor, follows
/// it, carries its word over, opens what it was sealed of re-keyed vaults
/// and stores the new fleet in place of the old.
#[allow(clippy::too_many_lines)] // one scripted story, told in order
pub async fn follow(dir: &Path, options: &FollowOptions<'_>) -> Result<()> {
    let FollowOptions {
        rendezvous,
        serving,
        locked,
        written_off,
        new_recovery_code,
        asks,
    } = *options;
    let names = Names::load(dir)?;
    let me = names.open(dir).await?;
    let who = me.name;
    let my_key = DeviceVaultKey::from_stored(read(dir, DEVICE_VAULT_FILE)?)?;
    let accepted = read_epoch(dir)?;
    let mut old = Fleet::open(dir)?;
    rejoin_old(&me, &old, rendezvous).await?;
    // The device making the new code has written it down by now.
    let yes = new_recovery_code
        .map(|paper| say_yes(dir, who, paper))
        .transpose()?
        .flatten();
    let follow = |view: &FleetReadResult| {
        view.succession
            .follow_move(accepted, me.sync_keys.clone(), yes.clone())
    };
    if asks {
        let view = read_until(&me, &mut old, &names, "a new recovery code", |view| {
            matches!(follow(view), Err(AccountFfiError::FleetSuccessorNeedsYes))
        })
        .await?;
        print_view(who, &view, &names, me.device_id());
        println!("{who}: asks about a new recovery code, and stays");
        store_fleet(dir, &old, accepted)?;
        return finish_as(&me, rendezvous, serving, STAYED).await;
    }
    // The tombstone, the successor and this device's key and ticket are
    // written together, and sync across one by one. A change that waited for
    // the user's yes removes nobody in the old document.
    let old_read = read_until(&me, &mut old, &names, "a successor it opens", |view| {
        (yes.is_some() || !view.removed.is_empty()) && follow(view).is_ok()
    })
    .await?;
    print_view(who, &old_read, &names, me.device_id());
    if locked {
        println!("{who}: locked");
    }
    let followed = follow(&old_read)?;
    let ticket = String::from_utf8(followed.ticket.clone())?;
    let doc = me.node.join_doc(ticket, nothing_downloaded()).await?;
    if unhex(&doc)? != followed.doc_id {
        bail!("{who}: the successor's ticket is for another document");
    }
    println!("{who}: followed epoch={}", followed.epoch);
    let new_encryption = keep_new_encryption(dir, &followed)?;
    let new_recovery = followed.new_recovery.clone();
    match (&new_recovery, &followed.replacement) {
        (Some(_), _) => println!("{who}: follows a new recovery code"),
        (None, Some(replacement)) => {
            crate::backup::carry(dir, who, replacement, &old.recovery)?;
        }
        (None, None) => {}
    }
    let identity = match &followed.new_identity {
        Some(identity) => {
            println!("{who}: follows new account keys");
            identity.clone()
        }
        None => old.identity.clone(),
    };
    let mut new = Fleet {
        identity,
        recovery: new_recovery.clone().unwrap_or_else(|| old.recovery.clone()),
        key: followed.key.clone(),
        doc,
        kept: Vec::new(),
        last_sequence: None,
    };
    let me_id = me.device_id().to_vec();
    let (identity, recovery) = (new.identity.clone(), new.recovery.clone());
    let new_read = read_until(&me, &mut new, &names, "the new document", |view| {
        view.epoch == Some(followed.epoch)
            && view.devices.iter().any(|d| d.enrolment.device_id == me_id)
            && view.vaults.len() + written_off.len() == old_read.vaults.len()
            && view
                .vaults
                .iter()
                .all(|v| !v.members.is_empty() || !v.carried.is_empty())
            && (new_recovery.is_none() || view.succession.new_backup_key().is_some())
            && (locked
                || new_encryption.as_ref().is_none_or(|encryption| {
                    view.succession
                        .take_up_account_keys(
                            me.sync_keys.clone(),
                            my_key.clone(),
                            identity.clone(),
                            encryption.clone(),
                            recovery.clone(),
                        )
                        .is_ok_and(|keys| keys.is_some())
                }))
    })
    .await?;
    let carried = old_read.succession.carry_over(
        new_read.succession.clone(),
        me.sync_keys.clone(),
        None,
        now_micros()?,
    )?;
    write_batch(&me, &mut new, carried).await?;
    if let Some(key) = new_read.succession.new_backup_key() {
        crate::backup::renew(dir, who, &key)?;
    }
    if new_encryption.is_some() && (locked || !take_up(dir, &me, &new_read, &new, &my_key)?) {
        println!("{who}: account keys not taken up");
    }
    let view = new.read(&me).await?;
    store_opened(dir, who, &me, &view, (!locked).then_some(&my_key))?;
    store_fleet(dir, &new, followed.epoch)?;
    print_view(who, &view, &names, me.device_id());
    finish(&me, rendezvous, serving).await
}

/// The user's yes on `who`'s device by the code on `paper`: `None`, said so,
/// if it isn't a new one.
fn say_yes(dir: &Path, who: &str, paper: &Path) -> Result<Option<Arc<NewRecoveryCodeYes>>> {
    let account = PairingAccountKeys::from_stored(read(dir, ACCOUNT_FILE)?)?;
    match NewRecoveryCodeYes::by_new_code(account, crate::backup::read_code(paper)?) {
        Ok(yes) => Ok(Some(yes)),
        Err(NewRecoveryCodeError::NotTheNewCode { check }) => {
            println!("{who}: not a new recovery code: {}", describe_check(check));
            Ok(None)
        }
    }
}

/// Keeps the new account encryption key a followed replacement signed until
/// the new account keys are taken up, locked or not: `None` for a move that
/// kept the account's keys.
fn keep_new_encryption(dir: &Path, followed: &FollowedFleet) -> Result<Option<Vec<u8>>> {
    if followed.new_identity.is_none() {
        return Ok(None);
    }
    let encryption = followed
        .new_encryption
        .clone()
        .context("a replacement with a new identity but no new encryption key")?;
    write_whole(dir, AWAITED_ENCRYPTION_FILE, &encryption)?;
    Ok(Some(encryption))
}

/// Opens what this device was sealed of each vault at its current epoch and
/// stores what differs from what it holds: the ticket with its relay key,
/// the keyfile key and the password with its vault key (`vault_key`, once
/// unlocked).
fn store_opened(
    dir: &Path,
    who: &str,
    me: &Device,
    view: &FleetReadResult,
    vault_key: Option<&Arc<DeviceVaultKey>>,
) -> Result<()> {
    for vault in &VAULTS {
        let Ok(ticket) = view
            .secrets
            .open_ticket(vault.id.to_vec(), me.sync_keys.clone())
        else {
            continue;
        };
        let ticket_file = vault_file(vault, TICKET_SUFFIX);
        if dir.join(&ticket_file).exists() && read(dir, &ticket_file)? == ticket {
            continue;
        }
        write_whole(dir, &ticket_file, &ticket)?;
        let keyfile_key = vault_key.map(|key| {
            view.secrets
                .open_keyfile_key(vault.id.to_vec(), me.sync_keys.clone(), key.clone())
        });
        if let Some(keyfile_key) = keyfile_key.transpose()? {
            write_whole(dir, &vault_file(vault, KEYFILE_SUFFIX), &keyfile_key)?;
        }
        if let Some(key) = vault_key {
            let password = open_password(view, vault, me, key)?;
            write_whole(dir, &vault_file(vault, PASSWORD_SUFFIX), &password)?;
        }
        let unlocked = yes(vault_key.is_some());
        println!(
            "{who}: opened {} ticket=yes keyfile-key={unlocked} password={unlocked}",
            vault.name,
        );
    }
    Ok(())
}

/// `account-removal-unlock`: the device kept in `dir`, unlocked after it
/// followed locked, opens the keyfile keys and passwords of re-keyed vaults
/// it was sealed.
pub async fn unlock(dir: &Path) -> Result<()> {
    let names = Names::load(dir)?;
    let me = names.open(dir).await?;
    let who = me.name;
    let my_key = DeviceVaultKey::from_stored(read(dir, DEVICE_VAULT_FILE)?)?;
    let epoch = read_epoch(dir)?;
    let mut fleet = Fleet::open(dir)?;
    fleet.open_doc(&me).await?;
    let view = fleet.read(&me).await?;
    // Followed a replacement locked: the new account keys wait for it.
    let account = PairingAccountKeys::from_stored(read(dir, ACCOUNT_FILE)?)?;
    if account.public_keys().identity != fleet.identity
        && !take_up(dir, &me, &view, &fleet, &my_key)?
    {
        println!("{who}: account keys not taken up");
    }
    for vault in &VAULTS {
        match view
            .secrets
            .open_keyfile_key(vault.id.to_vec(), me.sync_keys.clone(), my_key.clone())
        {
            Ok(key) => {
                let keyfile = vault_file(vault, KEYFILE_SUFFIX);
                if read(dir, &keyfile)? != key {
                    let password = open_password(&view, vault, &me, &my_key)?;
                    write_whole(dir, &keyfile, &key)?;
                    write_whole(dir, &vault_file(vault, PASSWORD_SUFFIX), &password)?;
                    println!("{who}: opened {} keyfile-key=yes password=yes", vault.name);
                }
            }
            // Not a member, or the vault was left out of the account.
            Err(AccountFfiError::VaultSecretsNotOpened | AccountFfiError::VaultUnknown) => {}
            Err(error) => return Err(error.into()),
        }
    }
    store_fleet(dir, &fleet, epoch)?;
    print_view(who, &view, &names, me.device_id());
    me.node.shutdown().await?;
    Ok(())
}

// ─── removed ────────────────────────────────────────────────────────────────

/// `account-removed-watch`: the device kept in `dir` reads the old fleet
/// document (through the ticket in `rendezvous`) until it is removed, says
/// so, and can't follow. It writes once more anyway, which its own read
/// refuses. `leaked`: it is handed the new document's key and ticket too
/// (from `rendezvous`), reads it, opens nothing of it, writes there, and
/// copies the entries of `serving`, the device running the removal, from
/// the old document into it verbatim.
pub async fn removed_watch(
    dir: &Path,
    rendezvous: &Path,
    serving: &str,
    leaked: bool,
) -> Result<()> {
    let names = Names::load(dir)?;
    let me = names.open(dir).await?;
    let who = me.name;
    let my_key = DeviceVaultKey::from_stored(read(dir, DEVICE_VAULT_FILE)?)?;
    let mut old = Fleet::open(dir)?;
    rejoin_old(&me, &old, rendezvous).await?;
    let me_id = me.device_id().to_vec();
    let view = read_until(&me, &mut old, &names, "its removal", |view| {
        view.removed.contains(&me_id) && view.successor_epoch.is_some()
    })
    .await?;
    print_view(who, &view, &names, &me_id);
    println!("{who}: this device was removed; it stops syncing");
    match view
        .succession
        .follow(read_epoch(dir)?, me.sync_keys.clone())
    {
        Ok(_) => bail!("{who}: a removed device followed the account"),
        Err(error) => println!(
            "{who}: follow refused reason={}",
            kebab(&format!("{error:?}"))
        ),
    }
    old.write(&me, info_record()).await?;
    let view = old.read(&me).await?;
    let reasons: BTreeSet<String> = view
        .refused
        .iter()
        .filter(|r| r.author == me.author)
        .map(|r| kebab(&format!("{:?}", r.reason)))
        .collect();
    for reason in reasons {
        println!("{who}: own writes refused reason={reason}");
    }

    if leaked {
        use_leaked(&me, &old, &names, rendezvous, serving, &my_key).await?;
    }
    finish(&me, rendezvous, serving).await
}

/// A removed device handed the new fleet document's key and ticket anyway
/// (from `rendezvous`): it reads the document, opens nothing of it, writes
/// there, and copies `serving`'s entries from the old document into it
/// verbatim.
async fn use_leaked(
    me: &Device,
    old: &Fleet,
    names: &Names,
    rendezvous: &Path,
    serving: &str,
    my_key: &Arc<DeviceVaultKey>,
) -> Result<()> {
    let who = me.name;
    let key = FleetKey::from_stored(wait_for(rendezvous, LEAKED_KEY_FILE).await?)?;
    let ticket = String::from_utf8(wait_for(rendezvous, LEAKED_TICKET_FILE).await?)?;
    let doc = me.node.join_doc(ticket, nothing_downloaded()).await?;
    let mut new = Fleet {
        identity: old.identity.clone(),
        recovery: old.recovery.clone(),
        key,
        doc,
        kept: Vec::new(),
        last_sequence: None,
    };
    let view = read_until(me, &mut new, names, "the leaked document", |view| {
        view.epoch.is_some() && !view.vaults.is_empty()
    })
    .await?;
    println!("{who}: read the leaked document");
    for vault in &view.vaults {
        let ticket = view
            .secrets
            .open_ticket(vault.vault_id.clone(), me.sync_keys.clone())
            .is_ok();
        let keyfile_key = view
            .secrets
            .open_keyfile_key(vault.vault_id.clone(), me.sync_keys.clone(), my_key.clone())
            .is_ok();
        let password = view
            .secrets
            .open_password(vault.vault_id.clone(), me.sync_keys.clone(), my_key.clone())
            .is_ok_and(|password| password.is_some());
        println!(
            "{who}: opened {} ticket={} keyfile-key={} password={}",
            vault_named(&vault.vault_id),
            yes(ticket),
            yes(keyfile_key),
            yes(password),
        );
    }
    new.write(me, info_record()).await?;
    // The device running the removal's old-document entries, copied.
    let mut copied = 0;
    for entry in me.node.list_entries(old.doc.clone()).await? {
        if names.author(&unhex(&entry.author)?) != serving {
            continue;
        }
        let value = me
            .node
            .fetch_checked_blob(
                old.doc.clone(),
                entry.hash_hex,
                keys_ffi::fleet_entry_max_bytes(),
            )
            .await?;
        me.node.set_entry(new.doc.clone(), entry.key, value).await?;
        copied += 1;
    }
    println!("{who}: copied {copied} entries from the old document");
    Ok(())
}

// ─── reading back ───────────────────────────────────────────────────────────

/// `account-removal-read`: the fleet as the device kept in `dir` holds it,
/// read by a fresh process from its own stores, with its accepted epoch and
/// whether its stored ticket for each vault it holds is for the vault's
/// current document. `forget_kept` reads without what the last read kept.
pub async fn read_back(dir: &Path, forget_kept: bool) -> Result<()> {
    let names = Names::load(dir)?;
    let me = names.open(dir).await?;
    let mut fleet = Fleet::open(dir)?;
    if forget_kept {
        fleet.kept.clear();
        println!("reopened: forgets what it kept");
    }
    fleet.open_doc(&me).await?;
    let view = fleet.read(&me).await?;
    println!("reopened: accepted epoch={}", read_epoch(dir)?);
    print_view("reopened", &view, &names, me.device_id());
    for held in held(dir)? {
        let current = view
            .vaults
            .iter()
            .find(|v| v.vault_id == held.vault_id)
            .is_some_and(|v| {
                write_ticket_document(&held.ticket).is_some_and(|doc| doc.as_slice() == v.doc_id)
            });
        println!(
            "reopened: holds {} current={}",
            vault_named(&held.vault_id),
            yes(current),
        );
    }
    me.node.shutdown().await?;
    Ok(())
}
