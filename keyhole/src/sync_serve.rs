//! `sync-serve`: one device syncing one vault through the sync lifecycle in
//! `keys-ffi` ([`keys_ffi::SyncService`]), as a client drives it.
//!
//! The device is a directory: its keys, its node's identity and its
//! document store, so the node it binds is the endpoint and author its
//! enrolment names. A run names the device's account to the service, first
//! making it, joining it or adding a device to it if asked
//! ([`crate::sync_account`]); the service reads the fleet document itself
//! and takes the roster from it. The device counts as enrolled once its
//! enrolment is stored, as a client's keys are read only then.
//!
//! The service keeps its own state beside the device's (`sync-state/`,
//! `sync-temp/`), and keyhole keeps what a client's registry would: the
//! vault's document id (`sync.doc`) and, once the account indexes it, its
//! id in the account (`sync.fleet-vault`), which the run names in its list.
//! The first run creates the document
//! (`--create`, writing a ticket for the other device) or joins one
//! (`--join`, waiting for that ticket); later runs reopen it.
//!
//! Nodes find each other over loopback through `--peers`, a directory both
//! devices share. With `--public-network` instead, the node is a client's:
//! on the public network, through the transport's default relays and
//! address lookup, so the devices can be on different machines; a pairing
//! then dials the other device's link (see [`crate::sync_account`]), and
//! a flag naming another device (`--switch-on`, `--switch-off`,
//! `--remove-device`, `--keep`) takes a file holding its id, as
//! `keyhole device-id` prints it, as well as its directory. Two sentinel files steer a run, so a scenario needs no
//! control channel: while `--lock-file` exists the vault is locked (no
//! engine attached, the mirror closed), and the run ends once `--stop-file`
//! exists. Edits are made between runs with keyhole's own verbs, which is
//! also what puts every run behind a close and reopen.
//!
//! A changed KDF setting the core says to adopt without asking is adopted
//! from the loop's save point, as a client's file-write funnel would; one
//! that waits for the user is left waiting.
//!
//! `--index-vault` puts the vault into the account's index through the
//! core's `index_vault`, with the account's keys (the core takes the
//! vault's keyfile and password from the run's key factors, and refuses a
//! vault without a keyfile), and keeps the id it returns; a refusal is printed
//! (`serve: indexing refused (…)`) and the run goes on. At each unlock, a run
//! takes its part in the vault once the account indexes its document (the
//! core's `take_part`): a vault it doesn't name by its id yet is given the
//! id, which it keeps and names, and the next pass seals itself the vault's
//! secrets and says what it holds, so removing it re-keys the vault. Until
//! another device has switched the vault on for it, it can only say what it
//! holds (`serve: held but not switched on`), and asks again on later ticks.
//! When the vault's status says the account moved it to another document
//! (a removal re-keyed it), an unlocked run takes the re-key up: it opens
//! the new keyfile and the password sealed to this device, changes the
//! vault to them and keeps the keyfile at `--keyfile`, joins the new
//! document with the core's `take_up_rekey` and keeps it in `sync.doc`,
//! then takes its part again. The keyfile the old document's copies open
//! with is kept aside, at `<keyfile>.previous-<document id>`, until the new
//! document is joined. A password taken from the account is the run's own: give it to
//! later runs in `$KEYHOLE_PASSWORD`.
//! A device the re-key left out is told so and keeps nothing new.
//! `--rekey-vault` re-keys the vault on its own (the core's `rekey_vault`)
//! for every device the fleet lists but those `--leave-out` names, and this
//! device takes that up as any member does; with the vault locked it doesn't
//! yet, as a client killed right after the re-key. `--put-back` does the same
//! for a vault the account doesn't index (the core's `put_back_vault`), as a
//! client's "Sync it again?" does. `--unjoined` acts as a
//! client killed after a re-key changed its copy to the new keyfile and
//! before it joined the new document: the run ends there. A re-key the core
//! refuses for want of a proof is offered (`rekey_offer`: `serve: re-key
//! offered epoch=<n> by=<device id>…`), and what was offered is kept, as a
//! client keeps it while its question is up; it is offered afresh after each
//! new read of the account, which may hold a later move. A later run with `--vouch-for
//! <device dir> --vouch-code <code>` takes that offer up on the user's word
//! (`vouched_rekey_factors`, `take_up_vouched_rekey`). `--device-code`
//! prints the run's own code, which is what the user types.
//! `--switch-off <device dir>` writes a switch intent to the fleet document
//! saying that device should no longer sync the vault, once this one has
//! taken its part; each run prints the vault's intents as they change
//! (`fleet: switches off=<n> here=<on|off|unset>`) once there are any.
//! `--switch-on <device dir>` switches the vault on for that device once
//! this one has taken its part, as often as given: the core's `switch_on` seals it the
//! vault's secrets at its current epoch, the device named by its id as
//! read from its own directory (a client's pairing record). `--switched-on`,
//! on a device with a copy of its own and no document yet, takes up a vault
//! switched on for it, as a client does: it waits for the core's
//! `switched_on` to list one, names the vault by that id, opens the keyfile
//! and password sealed to it (`switched_on_factors`; a device that had the
//! vault before must type the password, `--typed-password-env`), changes its
//! copy to them and keeps the keyfile at `--keyfile`, joins the document with
//! `take_up_switch_on`, keeps it in `sync.doc` and then takes its part.
//! With `--add-back`, as a client does when the user adds back a vault a
//! switch-off let go here, it first writes this device's own switch-on
//! (the core's `write_switch`) over the switch-off that stands for it.
//! With `--drop-records`, before that or before `--create`, it first lets go
//! of the records the vault has here, which the account must not list.
//! A device with no copy (no file at `--vault`) keeps the keyfile at
//! `--keyfile` and takes the password instead, whatever `$KEYHOLE_PASSWORD`
//! holds, and before it can open the vault takes a first copy (the core's `take_first_copy`), asked again each time the
//! count of peers' copies waiting changes: it prints what that skipped, or
//! each new refusal.
//! `--move-vault-unproven` signs the vault the account indexes, by the id
//! kept here, its next epoch on a document nobody syncs, with the account
//! identity key alone and no proof of the move, as whoever holds that key
//! can: every member then sees the vault moved on.
//! `--change-password` and the flags beside it change the vault's password, or
//! follow a change ([`crate::sync_password`]).
//! `--release` lets the vault go once it runs and the fleet indexes it (with
//! `--index-vault`, as soon as this run has indexed it, whether or not the
//! fleet has been read since): it asks the service to release and remove it, which returns only once
//! another device says it holds the release and the fleet has been read
//! since. If by that read another device still has a copy, it keeps this
//! one out of sync, moved aside to `<vault>.switched-off` (where a client
//! keeps it recoverable until the user discards it), and drops the ids it
//! kept, and the mirror unless it holds something the file doesn't; if none
//! does, it leaves the copy in place. Then it ends the run.
//! `--release-if-held` does the same through `release_if_held_elsewhere`:
//! only a device that says it holds this one's present copy may hear the
//! release.
//!
//! Every run that has taken its part acts on a switch-off another device
//! wrote for it, as a client does with no one asked: once the core's
//! `switched_off` lists the vault, it asks `release_switched_off` with its
//! own copy's head, printing each new refusal (`serve: switch-off waits
//! (…)`) and asking again on later ticks. Once it's let go, it keeps the
//! copy aside and ends the run in the same way.
//!
//! `--also-reads <device dir>` (as often as needed) tells the core that the
//! device whose directory that is, one of another account, writes the vault
//! too, so its copies are read: what each account says of its devices is
//! taken from their own enrolments. The core is told through a hook only
//! test drivers have.
//!
//! `--decline-kdf` declines each changed KDF setting that waits for the user.
//! `--ask-kdf-again` asks, as a user can beside such a refusal, to be asked
//! again about an account whose settings were declined before.
//!
//! `--unrecorded` acts as a client killed after `--join`, `--switched-on`
//! or a re-key taken up put the vault on a document, and before it kept
//! what the verb returned: the run keeps nothing and ends. Every run asks
//! the core's `doc_of` before its first list, as a client does at launch,
//! and keeps the document it names where that differs from `sync.doc`.
//!
//! Output is one line per event, for scenarios to grep: `serve: …` for what
//! keyhole did, `activity: …` for the core's activity log, `status: …` and
//! `node: …`, `account: …`, `fleet: …` (the vault in the account's index)
//! and `serve: roster …` whenever those change. A device another removed
//! from the account says so once its read shows it
//! (`serve: removed from the account successor_epoch=<n>`), as a client
//! tells its user, and runs on: forgetting the account is a run of its own
//! (`--forget-account`), as the user's answer to that is.
//! `serve: account quiet=true` says the run has everything its last read of
//! the account names and nothing new has come for a while: a device's
//! records arrive one by one, so another stopped before then may leave this
//! one without some of them.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, bail};
use keys_account::{AccountIdentity, OtherAccounts, Roster};
use keys_ffi::{
    DeviceSyncKeys, DeviceVaultKey, FleetLastCopy, FleetMemberState, FleetRecordInput,
    PairingAccountKeys, SavedState, SyncAccountPhase, SyncAccountProblem, SyncAccountStatus,
    SyncActivity, SyncCopiesSkipped, SyncDirs, SyncFirstCopyRefused, SyncIdentityError,
    SyncIdentityStore, SyncIndexOutcome, SyncMergeStatus, SyncNodeStatus, SyncOfferedMove,
    SyncPhase, SyncPublishStatus, SyncRekeyRefused, SyncRekeyVouch, SyncSealedFactors, SyncService,
    SyncStatusObserver, SyncVaultFileError, SyncVaultFileSnapshot, SyncVaultFiles,
    SyncVaultKeyError, SyncVaultKeyFactors, SyncVaultKeys, SyncVaultWanted, SyncVerbError,
    VaultSyncStatus, copy_head, open_device_enrolment,
};
use keys_sync::config::FLEET_READ_INTERVAL;

use crate::Session;
use crate::account::{ACCOUNT_FILE, ENROLMENT_FILE};
use crate::account::{DEVICE_SYNC_FILE, DEVICE_VAULT_FILE, SECRET_FILE_MODE, read};
use crate::account_net::{SYNC_POLL, SYNC_WAIT, unhex};
use crate::account_pair::{
    BLOB_DIR, DOC_DIR, NODE_IDENTITY_FILE, Reach, device_id_at, device_keys,
};
use crate::pairing::hex;
use crate::save_owed;
use crate::sync_account::{
    AccountSetup, describe_account, describe_standing, make_device, read_in_full, roster_size,
    set_up as set_up_account,
};
use crate::sync_password::{
    Changed, Changing, PasswordArgs, RekeysPassword, before_rekey, drop_aside, rekeys_password,
};
use crate::sync_succession::{self, RekeyedTo};

/// The service's own directories, inside the device's.
const STATE_DIR: &str = "sync-state";
const TEMP_DIR: &str = "sync-temp";
/// Where an adoption's save writes its temporary file, as a client that may
/// write the vault file but not its folder has it.
const SAVE_TEMP_DIR: &str = "save-temp";
/// The vault's document id, as the client's registry keeps it.
const DOC_FILE: &str = "sync.doc";
/// The move last offered to the user: its epoch, document, keyfile
/// commitment and holder's proof, a line each.
const OFFER_FILE: &str = "sync.offer";
/// The id keyhole gives the one vault a device syncs.
pub(crate) const VAULT_ID: &str = "keyhole-vault";
/// The vault's id in the account's index, as the client's registry keeps
/// it beside the vault.
const FLEET_VAULT_FILE: &str = "sync.fleet-vault";
/// What a run whose vault has another password than the account's prints.
const PASSWORD_DIFFERS: &str = "took part (password differs)";
/// How often a run looks at its sentinel files, saves what is owed and
/// reports a changed status.
const TICK: Duration = Duration::from_millis(100);
/// How long without a new read of the account counts as quiet: longer than
/// the core ever leaves between two reads, so what arrived just after one has
/// been read too.
const ACCOUNT_QUIET: Duration = FLEET_READ_INTERVAL.saturating_add(Duration::from_secs(1));
/// How long a joiner waits for the creator's ticket.
const TICKET_WAIT: Duration = Duration::from_secs(60);
/// What a file being written is called until it is whole.
const PARTIAL_SUFFIX: &str = ".partial";
/// Beside the vault's keyfile: a new one before the vault is changed to it,
/// and the one it opened with on the document this device still syncs.
const STAGED_SUFFIX: &str = ".new";
const PREVIOUS_SUFFIX: &str = ".previous-";
/// The code a host trait reports for a failure it has no name for.
const HOST_FAILURE: u32 = 1;

/// How a run comes by its document.
pub enum DocSource {
    /// Create it and write a ticket for the other device here.
    Create(PathBuf),
    /// Join the document whose ticket appears here.
    Join(PathBuf),
    /// Reopen the one `sync.doc` names, vouching for it on the run's word
    /// if `establish`.
    Stored { establish: bool },
    /// Take up the vault the account switches on for this device.
    SwitchedOn,
}

/// A device for a run to remove.
pub struct RemoveDevice {
    /// The removed device's directory.
    pub device: PathBuf,
    /// Ask only once this file exists.
    pub once: Option<PathBuf>,
    /// Re-key the vault the account indexes in the removal.
    pub rekey: bool,
    /// The remaining devices to leave out of that re-key: each its
    /// directory, or a file holding its id.
    pub leave_out: Vec<PathBuf>,
    /// Write off the vault the account indexes in the removal.
    pub write_off: bool,
    /// The file holding the account's id of another vault to write off.
    pub write_off_vault: Option<PathBuf>,
    /// How many of the vaults `--fill-vaults` made up to write off, first
    /// made first.
    pub write_off_filled: usize,
}

impl RemoveDevice {
    /// Removes `device`, with no vault to re-key or write off.
    pub fn alone(device: PathBuf) -> Self {
        Self {
            device,
            once: None,
            rekey: false,
            leave_out: Vec::new(),
            write_off: false,
            write_off_vault: None,
            write_off_filled: 0,
        }
    }
}

/// The epoch [`Serve::move_vault_unproven`] signs the indexed vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnprovenEpoch {
    /// The one above the vault's.
    Next,
    /// The highest there is, which no re-key can go above.
    Highest,
}

/// One `sync-serve` run.
#[allow(clippy::struct_excessive_bools)] // independent scenario switches
pub struct Serve {
    pub device: PathBuf,
    pub vault: PathBuf,
    pub network: Network,
    pub doc: DocSource,
    pub account: AccountSetup,
    pub lock_file: Option<PathBuf>,
    /// While it exists nothing is saved, and a lock deletes the mirror.
    pub unsaved_while: Option<PathBuf>,
    pub stop_file: PathBuf,
    /// Where the transport's own diagnostic log goes, if anywhere.
    pub diagnostic_log: Option<PathBuf>,
    pub password: String,
    pub keyfile: Option<Vec<u8>>,
    /// Where the vault's keyfile is kept, so a re-key taken up keeps the
    /// new one there for later runs.
    pub keyfile_path: Option<PathBuf>,
    /// Put the vault into the account's index once the run has its
    /// document.
    pub index_vault: bool,
    /// Grow the account by fiat to this many current devices
    /// ([`crate::sync_fill`]).
    pub fill_devices: Option<usize>,
    /// Grow the account by fiat to this many indexed vaults.
    pub fill_vaults: Option<usize>,
    /// Let the vault go once it runs and the fleet indexes it, or, indexed
    /// by this run, without waiting for the fleet to say so: release it, and
    /// on success move the vault file aside, with its mirror if that holds
    /// something the file doesn't, and delete the mirror otherwise, and
    /// `sync.doc`; or, if no other device still has a copy, leave them all in
    /// place. Then end the run.
    pub release: Option<Release>,
    /// Sign the indexed vault an epoch on a document nobody syncs it on,
    /// with the account identity key alone (no move proof).
    pub move_vault_unproven: Option<UnprovenEpoch>,
    /// Remove a device, once the fleet lists it.
    pub remove_device: Option<RemoveDevice>,
    /// Run Lost or Stolen, once the fleet lists the devices to keep.
    pub lost_or_stolen: Option<sync_succession::LostOrStolenArgs>,
    /// Re-key the vault on its own, or put it back, once the fleet lists the
    /// devices to leave out.
    pub rekey_vault: Option<sync_succession::RekeyVaultArgs>,
    /// End the run once a re-key changed the vault to the new keyfile,
    /// before joining the new document.
    pub unjoined: bool,
    /// Name no move the service reports, only say which waits.
    pub hold_move: bool,
    /// Where the user puts the characters read off the device that made a new
    /// recovery code, to answer this device's question about it.
    pub compare_new_code: Option<PathBuf>,
    /// Take up a re-key whose move isn't proven to this device on the user's
    /// word, for this device, with the code typed.
    pub vouch: Option<(PathBuf, String)>,
    /// The vault's password as the user types it when asked: by a re-key
    /// taken up on their word that changes it, or a switch-on for a device
    /// that had the vault before.
    pub typed_password: Option<String>,
    /// What to do about the vault's password.
    pub changing: PasswordArgs,
    /// The password a re-key by this run changes the vault to.
    pub rekey_password: Option<String>,
    /// Print this device's own code.
    pub show_device_code: bool,
    /// Devices whose content the node never fetches.
    pub never_fetch_from: Vec<PathBuf>,
    /// How long a move taken up serves the fleet document it left, in
    /// place of the core's window (loopback only).
    pub previous_doc_window: Option<Duration>,
    /// Forget the account, delete its keys and the device's, and end.
    pub forget_account: bool,
    /// Switch the vault on for each device whose directory this is, once
    /// the fleet lists it and this device has taken its part.
    pub switch_on: Vec<PathBuf>,
    /// Switch the vault off for the device whose directory this is, once
    /// the fleet lists it and this device has taken its part.
    pub switch_off: Option<PathBuf>,
    /// With `--switched-on`, first switch the vault back on for this
    /// device over a switch-off that stands for it, as a client does when
    /// the user adds the vault back.
    pub add_back: bool,
    /// Let go of the vault's records here before giving it others.
    pub drop_records: bool,
    /// What the run does with a document a verb put the vault on.
    pub recording: Recording,
    /// Devices of other accounts that write the vault, whose copies the run
    /// reads too.
    pub also_reads: Vec<PathBuf>,
    /// Decline each changed KDF setting that waits for the user.
    pub decline_kdf: bool,
    /// Have the core ask again about the settings of an account whose copy
    /// it refuses for ones declined before.
    pub ask_kdf_again: bool,
}

/// Where the run's node reaches its peers.
pub enum Network {
    /// Over loopback only, finding them through the addresses each node
    /// leaves in this directory.
    Loopback { peers: PathBuf },
    /// On the public network, as a client's node: the transport's default
    /// relays and address lookup.
    Public,
}

impl Network {
    /// How a pairing on this network reaches the other device.
    fn reach(&self) -> Reach {
        match self {
            Self::Loopback { .. } => Reach::Loopback,
            Self::Public => Reach::Public,
        }
    }
}

/// What a run does with the document a verb (`--join`, `--switched-on`, a
/// re-key taken up) put the vault on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recording {
    /// Keep it in `sync.doc` and name it in the list, as a client does.
    Keep,
    /// Keep nothing and end the run, as a client killed after the verb and
    /// before it recorded what the verb returned. The next run finds the
    /// document with the core's `doc_of`.
    Lose,
}

pub async fn run(serve: Serve) -> Result<()> {
    if let Some(path) = &serve.diagnostic_log {
        keys_ffi::keys_iroh_sync::enable_diagnostic_log(path.to_string_lossy().into_owned())
            .context("enable the diagnostic log")?;
    }
    let device = &serve.device;
    if serve.account.makes_device() {
        make_device(device)?;
    }
    let keys = Arc::new(Keys {
        factors: Mutex::new(Factors {
            password: serve.password.clone(),
            keyfile: serve.keyfile.clone(),
        }),
    });
    let service = start_service(&serve, Arc::clone(&keys)).await?;
    set_up_account(&service, device, &serve.account, serve.network.reach()).await?;
    if serve.forget_account {
        let result = sync_succession::forget(&service, device).await;
        service.shutdown().await;
        println!("serve: stopped");
        return result;
    }

    if serve.show_device_code {
        let keys = DeviceSyncKeys::from_stored(read(device, DEVICE_SYNC_FILE)?)?;
        println!("serve: device code {}", keys.device_code());
    }

    let doc_file = device.join(DOC_FILE);
    let stored = stored_doc(&serve, &service, &doc_file).await?;
    match (&serve.doc, stored) {
        (DocSource::Stored { establish }, Some(doc)) => {
            service
                .set_desired(vec![wanted(Some(doc.clone()), named(device)?)])
                .await?;
            println!("serve: doc {}", hex(&doc));
            if *establish {
                service.establish(VAULT_ID.to_owned(), doc.clone()).await?;
                println!("serve: established");
            }
        }
        (DocSource::Stored { .. }, None) => bail!("no document yet: pass --create or --join"),
        (DocSource::SwitchedOn, None) => {
            if !take_up_switch_on(&serve, &service, &keys).await? {
                return end_early(&service).await;
            }
        }
        (DocSource::Create(_) | DocSource::Join(_) | DocSource::SwitchedOn, Some(_)) => {
            bail!("the device already has a document for the vault")
        }
        (DocSource::Create(ticket_file), None) => {
            if !create_and_share(&service, &doc_file, ticket_file).await? {
                return end_early(&service).await;
            }
        }
        (DocSource::Join(ticket_file), None) => {
            service.set_desired(Vec::new()).await?;
            let ticket = wait_for_file(ticket_file).await?;
            let doc = service.join(VAULT_ID.to_owned(), ticket).await?;
            if serve.recording == Recording::Lose {
                println!("serve: doc not recorded");
                return end_early(&service).await;
            }
            write_whole(&doc_file, hex(&doc).as_bytes())?;
            println!("serve: doc {}", hex(&doc));
        }
    }

    if serve.fill_devices.is_some() || serve.fill_vaults.is_some() {
        crate::sync_fill::fill(&service, device, serve.fill_devices, serve.fill_vaults).await?;
    }
    if !serve.also_reads.is_empty() {
        let accounts = other_accounts(&serve.also_reads)?;
        println!("serve: reading other accounts {}", accounts.len());
        service.set_other_accounts(VAULT_ID.to_owned(), accounts)?;
    }
    if serve.index_vault {
        index_vault(&serve, &service).await?;
    }
    if let Some(epoch) = serve.move_vault_unproven {
        move_vault_unproven(&serve, &service, epoch).await?;
    }
    let mut session = None;
    if let Some(removing) = &serve.remove_device {
        // A vault is re-keyed only while it is open, its password known to
        // be the account's.
        if removing.rekey {
            session = Some(unlock(&serve, &service, &keys).await?);
        }
        remove_device(&serve, &service, removing).await?;
    }
    if let Some(args) = &serve.lost_or_stolen {
        let rekeyed = moved_vault(device, args.rekey)?;
        sync_succession::lost_or_stolen(&service, device, VAULT_ID, args, rekeyed).await?;
    }
    if let Some(args) = &serve.rekey_vault {
        let new_password = before_rekey(device, serve.rekey_password.as_ref())?;
        sync_succession::rekey_vault(&service, device, VAULT_ID, args, new_password).await?;
    }
    let result = serve_until_stopped(&serve, &service, &keys, session).await;
    service.shutdown().await;
    println!("serve: stopped");
    result
}

/// Removes a device as `removing` says.
async fn remove_device(
    serve: &Serve,
    service: &SyncService,
    removing: &RemoveDevice,
) -> Result<()> {
    let device = &serve.device;
    let rekeyed = RekeyedTo {
        vault_id: moved_vault(device, removing.rekey)?,
        new_password: before_rekey(device, serve.rekey_password.as_ref())?,
    };
    let mut written_off = written_off_vault(removing.write_off_vault.as_deref())?;
    written_off.extend(moved_vault(device, removing.write_off)?);
    written_off.extend(crate::sync_fill::filled_vaults(removing.write_off_filled));
    sync_succession::remove_device(service, device, removing, rekeyed, written_off).await
}

/// Makes the vault a document and writes a ticket for it to `ticket_file`;
/// whether it made one ([`create_doc`]).
async fn create_and_share(
    service: &SyncService,
    doc_file: &Path,
    ticket_file: &Path,
) -> Result<bool> {
    service.set_desired(Vec::new()).await?;
    let Some(doc) = create_doc(service).await? else {
        return Ok(false);
    };
    write_whole(doc_file, hex(&doc).as_bytes())?;
    println!("serve: doc {}", hex(&doc));
    let ticket = service.share_ticket(VAULT_ID.to_owned()).await?;
    write_whole(ticket_file, ticket.as_bytes())?;
    println!("serve: ticket written");
    Ok(true)
}

/// Makes the vault a document, as a client does when the user turns its
/// sync on: with an account named, once the account is read in full, and
/// asking first whether it has room (`room_for_vault`), as a client asks
/// before offering. It creates whatever the ask said, so a refusal comes
/// from `create_doc` itself; an ask that said full is printed
/// (`serve: room refused (…)`), and a create it let through is an error.
/// A refusal is printed (`serve: create refused (…)`), and nothing is made:
/// the vault goes on unsynced, its file untouched.
async fn create_doc(service: &SyncService) -> Result<Option<Vec<u8>>> {
    let deadline = tokio::time::Instant::now() + SYNC_WAIT;
    if service.account_status().phase != SyncAccountPhase::NoAccount {
        await_read_in_full(service, deadline).await?;
    }
    loop {
        let said_full = match service.room_for_vault() {
            Err(error @ SyncVerbError::AccountFull { .. }) => {
                println!("serve: room refused ({error:?})");
                true
            }
            _ => false,
        };
        match service.create_doc(VAULT_ID.to_owned()).await {
            Ok(_) if said_full => bail!("create made a document the account had no room for"),
            Ok(doc) => return Ok(Some(doc)),
            Err(SyncVerbError::FleetUnread) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(SYNC_POLL).await;
            }
            Err(error @ SyncVerbError::AccountFull { .. }) => {
                println!("serve: create refused ({error:?})");
                return Ok(None);
            }
            Err(error) => return Err(error.into()),
        }
    }
}

/// Waits until the account is read in full, or fails at `deadline`.
async fn await_read_in_full(service: &SyncService, deadline: tokio::time::Instant) -> Result<()> {
    while !read_in_full(service) {
        if tokio::time::Instant::now() >= deadline {
            bail!("the account was never read in full");
        }
        tokio::time::sleep(SYNC_POLL).await;
    }
    Ok(())
}

/// Lets go of the vault's records on `doc`, as a client does with records
/// the account, once read in full, doesn't list, of a vault it was never
/// given an id for: the core deletes the
/// document, then what the client kept of it goes. The vault file and its
/// keyfile are left as they are.
async fn drop_records(device: &Path, service: &SyncService, doc: Vec<u8>) -> Result<()> {
    service
        .set_desired(vec![wanted(Some(doc.clone()), None)])
        .await?;
    await_read_in_full(service, tokio::time::Instant::now() + SYNC_WAIT).await?;
    let listed = (service.account_status().read)
        .is_some_and(|read| read.vaults.iter().any(|vault| vault.doc_id == doc));
    if listed {
        bail!("the account lists the vault's document: its records are kept");
    }
    if named(device)?.is_some() {
        bail!("the vault has an id in the account: its records are kept");
    }
    let removal = service.remove(VAULT_ID.to_owned()).await?;
    fs::remove_file(device.join(DOC_FILE))?;
    println!("serve: records dropped ({removal:?})");
    Ok(())
}

/// The vault's document as `doc_file` keeps it, or as the core's `doc_of`
/// names it where that differs, kept now: asked before any list, as a
/// client asks at launch, so a run that ended before keeping what a verb
/// returned keeps it, and lets the keyfile kept aside for the document
/// before it go. With `--drop-records` it is let go and there is none
/// ([`drop_records`]).
async fn stored_doc(
    serve: &Serve,
    service: &SyncService,
    doc_file: &Path,
) -> Result<Option<Vec<u8>>> {
    let kept = if doc_file.exists() {
        Some(unhex(fs::read_to_string(doc_file)?.trim())?)
    } else {
        None
    };
    let stored = match service.doc_of(VAULT_ID.to_owned()).await? {
        Some(doc) if kept.as_ref() != Some(&doc) => {
            write_whole(doc_file, hex(&doc).as_bytes())?;
            drop_left_keyfiles(serve)?;
            println!("serve: doc recovered {}", hex(&doc));
            Some(doc)
        }
        _ => kept,
    };
    if serve.drop_records {
        drop_records(
            &serve.device,
            service,
            stored.context("no records to drop")?,
        )
        .await?;
        return Ok(None);
    }
    Ok(stored)
}

fn dirs(device: &Path) -> Result<SyncDirs> {
    Ok(SyncDirs {
        state_dir: dir_in(device, STATE_DIR)?,
        temp_dir: dir_in(device, TEMP_DIR)?,
        blob_dir: device.join(BLOB_DIR).to_string_lossy().into_owned(),
        doc_dir: device.join(DOC_DIR).to_string_lossy().into_owned(),
    })
}

/// Starts the sync service of `device`, which syncs no vault, over loopback
/// through `peers`.
pub(crate) fn start_without_vaults(device: &Path, peers: &Path) -> Result<Arc<SyncService>> {
    Ok(SyncService::new_loopback(
        &dirs(device)?,
        peers.to_owned(),
        BTreeSet::new(),
        None,
        Arc::new(Files(device.join("no-vault"))),
        Arc::new(Keys {
            factors: Mutex::default(),
        }),
        Arc::new(Identity(device.to_owned())),
        Arc::new(Printer),
    ))
}

/// Starts the sync service on the device's directories and the network the
/// run asks for, with the run's vault file and keys as its host.
async fn start_service(serve: &Serve, keys: Arc<Keys>) -> Result<Arc<SyncService>> {
    let device = &serve.device;
    let dirs = dirs(device)?;
    let files = Arc::new(Files(serve.vault.clone()));
    let host_keys = keys as Arc<dyn SyncVaultKeys>;
    let identity = Arc::new(Identity(device.clone()));
    Ok(match &serve.network {
        Network::Loopback { peers } => SyncService::new_loopback(
            &dirs,
            peers.clone(),
            authors_of(device, &serve.never_fetch_from)?,
            serve.previous_doc_window,
            files,
            host_keys,
            identity,
            Arc::new(Printer),
        ),
        Network::Public => {
            SyncService::new(
                dirs,
                Vec::new(),
                files,
                host_keys,
                identity,
                Arc::new(Printer),
            )
            .await
        }
    })
}

/// Ends the run before its loop: a switch-on refused, or a client killed
/// before it recorded the document a verb returned (the core had its own
/// record of it on disk before the verb returned).
async fn end_early(service: &SyncService) -> Result<()> {
    service.shutdown().await;
    println!("serve: stopped");
    Ok(())
}

/// The accounts of the devices whose directories are `devices`, each listing
/// those of them that are its own, from their enrolments.
fn other_accounts(devices: &[PathBuf]) -> Result<OtherAccounts> {
    let mut enrolments: BTreeMap<AccountIdentity, Vec<Vec<u8>>> = BTreeMap::new();
    for dir in devices {
        let identity = PairingAccountKeys::from_stored(read(dir, ACCOUNT_FILE)?)?
            .public_keys()
            .identity;
        let identity = AccountIdentity::try_from(identity.as_slice())
            .context("an account identity that isn't a composite signing key's length")?;
        enrolments
            .entry(identity)
            .or_default()
            .push(read(dir, ENROLMENT_FILE)?);
    }
    let mut accounts = OtherAccounts::default();
    for (identity, enrolments) in enrolments {
        let roster = Roster::open(&identity, enrolments.iter().map(Vec::as_slice))?;
        accounts.insert(identity, roster)?;
    }
    Ok(accounts)
}

/// The document authors of the devices whose directories are `devices`, as
/// their enrolments (read under `device`'s account) bind them.
fn authors_of(device: &Path, devices: &[PathBuf]) -> Result<BTreeSet<[u8; 32]>> {
    if devices.is_empty() {
        return Ok(BTreeSet::new());
    }
    let identity = PairingAccountKeys::from_stored(read(device, ACCOUNT_FILE)?)?
        .public_keys()
        .identity;
    devices
        .iter()
        .map(|dir| {
            let enrolment = open_device_enrolment(read(dir, ENROLMENT_FILE)?, identity.clone())?;
            <[u8; 32]>::try_from(enrolment.author_id.as_slice())
                .context("an author id that isn't 32 bytes")
        })
        .collect()
}

/// Opens the vault, and hands the service its engine.
async fn unlock(serve: &Serve, service: &SyncService, keys: &Keys) -> Result<Session> {
    let opened = keys.open(&serve.vault).await?;
    service.attach_engine(
        VAULT_ID.to_owned(),
        Arc::clone(&opened.engine),
        serve.vault.to_string_lossy().into_owned(),
    )?;
    println!("serve: unlocked");
    Ok(opened)
}

/// The run's loop: follow the lock file, save what the engine owes its
/// file (the client's save path, which a merge relies on), and report what
/// changed, until the stop file appears.
/// `session` is the vault, if it is open already.
async fn serve_until_stopped(
    serve: &Serve,
    service: &SyncService,
    keys: &Keys,
    mut session: Option<Session>,
) -> Result<()> {
    let mut reported = Reported::default();
    let mut last_held = None;
    let mut released = false;
    let mut took_part = false;
    let mut last_part = None;
    let mut rekeying = Rekeying::default();
    let mut switching = Switching::default();
    let mut awaited_keys = None;
    let mut last_asked = None;
    let mut held_move = None;
    let mut first_copy = FirstCopy::default();
    let mut changing = Changing::default();
    while !serve.stop_file.exists() {
        let (locked, unsaved) = asked_to_lock(serve);
        match (&session, locked) {
            (None, false) if !serve.vault.exists() => {
                first_copy.take(serve, service).await?;
            }
            (None, false) => {
                session = Some(unlock(serve, service, keys).await?);
                took_part = false;
            }
            (Some(_), true) => {
                lock(serve, service, session.take(), unsaved).await?;
            }
            _ => {}
        }
        if let Some(open) = &session
            && !unsaved
            && open.owes_write()?
        {
            save_owed::settle(open, None, false).await?;
            println!("serve: saved");
        }
        if session.is_some() {
            adopt_unasked(serve, service).await?;
        }
        answer_kdf(serve, service).await?;
        if let Some(open) = &session {
            report_held(open, &mut last_held)?;
        }
        last_asked = sync_succession::answer_new_code(serve, service, last_asked).await?;
        // A device takes its part again after naming a move, and asks again
        // for a re-key a read of the old document refused: the new one may
        // index the vault at an epoch it can take up.
        if serve.hold_move {
            sync_succession::print_held_move(service, &mut held_move);
        } else if sync_succession::take_up_move(service, &serve.device, &mut awaited_keys).await? {
            took_part = false;
            rekeying = Rekeying::default();
        }
        reported.print_changes(serve, service)?;
        match rekeying.step(serve, service, keys, &mut session).await? {
            Some(RekeyStep::CutShort) => break,
            Some(RekeyStep::Settled | RekeyStep::AskAgain) => took_part = false,
            Some(RekeyStep::AskNextRead) | None => {}
        }
        if session.is_some()
            && !took_part
            && matches!(reported.fleet, Some(FleetVault::Indexed { .. }))
        {
            took_part = take_part(serve, service, &mut last_part).await?;
            switching = Switching::default(); // taking part again may be at a new epoch
        }
        if took_part && session.is_some() {
            let differs = last_part == Some(PASSWORD_DIFFERS);
            let step = changing.step(serve, (service, keys), &mut session, differs);
            match step.await? {
                Changed::TakePartAgain => took_part = false,
                Changed::Nothing | Changed::AskAgain => {}
            }
        }
        if took_part && switching.settle(serve, service, &mut session).await? {
            return Ok(());
        }
        if let Some(asked) = serve.release
            && !released
            && matches!(
                service.status(VAULT_ID.to_owned())?.phase,
                SyncPhase::Running { .. }
            )
            && (serve.index_vault || matches!(reported.fleet, Some(FleetVault::Indexed { .. })))
        {
            if release(serve, service, asked, &mut session).await? {
                return Ok(());
            }
            released = true;
        }
        tokio::time::sleep(TICK).await;
    }
    if let Some(open) = session {
        service.detach_engine(VAULT_ID.to_owned())?;
        save_owed::settle(&open, None, true).await?;
    }
    Ok(())
}

/// Whether the run is asked to lock the vault, and to leave what it owes
/// unsaved.
fn asked_to_lock(serve: &Serve) -> (bool, bool) {
    let asked = |file: &Option<PathBuf>| file.as_ref().is_some_and(|file| file.exists());
    let locked = asked(&serve.lock_file);
    let unsaved = asked(&serve.unsaved_while);
    // One file renamed to the other between the two looks is a lock, not
    // leave to save first.
    (locked || (!unsaved && asked(&serve.lock_file)), unsaved)
}

/// Locks the vault: saves what it owes and closes it, and if that's refused,
/// says why and closes it all the same, the mirror keeping what's owed for
/// the next unlock (which waits for this to end). Or, `unsaved`, deletes the
/// mirror with it.
async fn lock(
    serve: &Serve,
    service: &SyncService,
    session: Option<Session>,
    unsaved: bool,
) -> Result<()> {
    service.detach_engine(VAULT_ID.to_owned())?;
    if let Some(closing) = session {
        if unsaved {
            drop(closing);
            let mirror = crate::mirror_dir_for(&serve.vault);
            fs::remove_dir_all(&mirror).with_context(|| format!("delete {}", mirror.display()))?;
        } else {
            match save_owed::settle(&closing, None, true).await {
                Ok(saved) => println!("serve: closing {}", save_owed::outcome_name(saved.outcome)),
                Err(refusal) => {
                    println!(
                        "serve: closing unsaved ({})",
                        save_owed::case_name(&refusal)
                    );
                    closing.engine.close()?;
                }
            }
        }
    }
    println!("serve: locked");
    Ok(())
}

/// Closes a vault this device has let go. Says whether the file, which is
/// kept aside, needs its mirror kept with it: while a conflict is held, whose
/// other side may be nowhere else, or if the file couldn't be written whole.
/// With no conflict held it's always written outright: `save_owed` leaves a
/// file short of an old version alone, and names it only from the engine that
/// merged that file. A locked vault can't be asked, so its mirror, if it has
/// one, is kept.
async fn close_let_go(
    serve: &Serve,
    service: &SyncService,
    session: Option<Session>,
) -> Result<bool> {
    let Some(open) = session else {
        let mirror_exists = crate::mirror_dir_for(&serve.vault).exists();
        if mirror_exists {
            println!("serve: mirror needed (locked)");
        }
        return Ok(mirror_exists);
    };
    service.detach_engine(VAULT_ID.to_owned())?;
    let needed_for = match write_whole_and_close(&open).await {
        Ok(saved) if !saved.held_conflicts.is_empty() => {
            format!("held {}", saved.held_conflicts.len())
        }
        Ok(saved) if !saved.entries_held_in_part.is_empty() => {
            format!("held in part {}", saved.entries_held_in_part.len())
        }
        Ok(_) => return Ok(false),
        Err(error) => format!("unsaved: {error:#}"),
    };
    println!("serve: mirror needed ({needed_for})");
    Ok(true)
}

/// Saves what the vault owes, writes the file outright unless a conflict is
/// held, and closes. The answer is the close's own: a merge that was under way
/// when the engine was detached can still park a conflict before it.
async fn write_whole_and_close(open: &Session) -> Result<SavedState> {
    let saved = save_owed::settle(open, None, false).await?;
    if saved.held_conflicts.is_empty() {
        open.save().await?;
    }
    Ok(save_owed::settle(open, None, true).await?)
}

/// Taking a first copy, for a device with no copy of the vault.
#[derive(Default)]
struct FirstCopy {
    /// The count of peers' copies waiting when every one was last skipped:
    /// asked again only once it changes, standing in for a user who asks
    /// again once more copies are offered (a client never asks in a loop).
    /// Not on every new head: a peer publishing would then set this device
    /// deriving keys at will. A run started again asks afresh.
    skipped_at: Option<u32>,
    /// The last refusal printed.
    refused: Option<String>,
}

impl FirstCopy {
    /// Asks the core for a first copy at `--vault`, as a client does while
    /// the vault has no file, and prints what came of it.
    async fn take(&mut self, serve: &Serve, service: &SyncService) -> Result<()> {
        let waiting = match service.status(VAULT_ID.to_owned())?.merge {
            SyncMergeStatus::PendingUnlock { heads } => heads,
            _ => 0,
        };
        if self.skipped_at == Some(waiting) {
            return Ok(());
        }
        let path = serve.vault.to_string_lossy().into_owned();
        let refused = match service
            .take_first_copy(VAULT_ID.to_owned(), path, None)
            .await
        {
            Ok(skipped) => {
                println!("serve: first copy taken {}", skips(&skipped));
                return Ok(());
            }
            Err(SyncVerbError::FirstCopyRefused {
                reason: SyncFirstCopyRefused::NoneTaken { skipped },
            }) => {
                self.skipped_at = Some(waiting);
                format!("NoneTaken {}", skips(&skipped))
            }
            Err(SyncVerbError::FirstCopyRefused { reason }) => format!("{reason:?}"),
            // Not yet: the vault is still starting, or its key is locked.
            Err(
                SyncVerbError::NotRunning
                | SyncVerbError::KeyUnavailable
                | SyncVerbError::NodeUnavailable { .. },
            ) => return Ok(()),
            Err(error) => bail!("taking a first copy failed ({error:?})"),
        };
        if self.refused.as_ref() != Some(&refused) {
            println!("serve: first copy refused {refused}");
            self.refused = Some(refused);
        }
        Ok(())
    }
}

/// The copies a first copy skipped, by why.
fn skips(skipped: &SyncCopiesSkipped) -> String {
    let SyncCopiesSkipped {
        unreachable,
        mismatched,
        key_refused,
        kdf_past_ceiling,
        unreadable,
        untried,
    } = skipped;
    format!(
        "unreachable={unreachable} mismatched={mismatched} key_refused={key_refused} \
         kdf_past_ceiling={kdf_past_ceiling} unreadable={unreadable} untried={untried}"
    )
}

/// Prints how many entries hold a parked conflict, when it changed since
/// `last`.
fn report_held(open: &Session, last: &mut Option<usize>) -> Result<()> {
    let held = open
        .engine
        .entries_with_parked_conflict()
        .map_err(|e| anyhow::anyhow!("entries_with_parked_conflict: {e:?}"))?
        .len();
    if *last != Some(held) {
        println!("serve: held {held}");
        *last = Some(held);
    }
    Ok(())
}

/// What the run last printed of each line it prints when it changes.
#[derive(Default)]
struct Reported {
    status: String,
    node: String,
    account: String,
    roster: Option<usize>,
    /// How many vaults the account indexes, as the last read in full said.
    vaults: Option<usize>,
    /// The last `yet-to-follow=` line.
    standing: String,
    /// When the account was last read, and when this run saw that.
    account_read: Option<(u64, tokio::time::Instant)>,
    account_quiet: Option<bool>,
    epoch: Option<u64>,
    fleet: Option<FleetVault>,
    switches: Option<String>,
    copy_elsewhere: Option<bool>,
    copy_up_to_date_elsewhere: Option<bool>,
    /// This device's id, once its keys are there to read it from.
    me: Option<Vec<u8>>,
    /// The successor epoch of a removal the read shows of this device.
    removed: Option<u64>,
}

impl Reported {
    /// Prints each line whose value changed since it was last printed.
    fn print_changes(&mut self, serve: &Serve, service: &SyncService) -> Result<()> {
        let status = describe(&service.status(VAULT_ID.to_owned())?);
        if status != self.status {
            println!("status: {status}");
            self.status = status;
        }
        let node = describe_node(&service.node_status());
        if node != self.node {
            println!("node: {node}");
            self.node = node;
        }
        let account = describe_account(service);
        if account != self.account {
            println!("account: {account}");
            self.account = account;
        }
        let roster = roster_size(service);
        if roster != self.roster {
            if let Some(size) = roster {
                println!("serve: roster {size}");
            }
            self.roster = roster;
        }
        let vaults = crate::sync_account::read_in_full(service)
            .then(|| service.account_status().read)
            .flatten()
            .map(|read| read.vaults.len());
        if vaults.is_some() && vaults != self.vaults {
            if let Some(count) = vaults {
                println!("serve: account vaults {count}");
            }
            self.vaults = vaults;
        }
        let account_status = service.account_status();
        let standing = describe_standing(&account_status);
        if standing != self.standing {
            println!("serve: {standing}");
            self.standing = standing;
        }
        self.print_quiet(&account_status);
        let epoch = account_status.read.and_then(|read| read.epoch);
        if epoch != self.epoch {
            if let Some(epoch) = epoch {
                println!("serve: fleet epoch {epoch}");
            }
            self.epoch = epoch;
        }
        let fleet = fleet_vault(serve, service)?;
        if Some(fleet) != self.fleet {
            println!("fleet: {fleet}");
            self.fleet = Some(fleet);
        }
        let switches = switches(serve, service)?;
        if switches.is_some() && switches != self.switches {
            println!(
                "fleet: switches {}",
                switches.as_deref().unwrap_or_default()
            );
            self.switches = switches;
        }
        // A device yet to take its first copy has none to compare.
        let last_copy = if serve.vault.exists() {
            last_copy(serve, service)?
        } else {
            None
        };
        let elsewhere = last_copy.as_ref().map(is_elsewhere);
        if elsewhere != self.copy_elsewhere {
            if let Some(elsewhere) = elsewhere {
                println!("fleet: copy elsewhere={elsewhere}");
            }
            self.copy_elsewhere = elsewhere;
        }
        let up_to_date = last_copy.as_ref().map(is_up_to_date_elsewhere);
        if up_to_date != self.copy_up_to_date_elsewhere {
            if let Some(up_to_date) = up_to_date {
                println!("fleet: copy up-to-date elsewhere={up_to_date}");
            }
            self.copy_up_to_date_elsewhere = up_to_date;
        }
        if self.me.is_none() {
            self.me = device_id_at(&serve.device).ok();
        }
        let removed = self
            .me
            .as_deref()
            .and_then(|me| sync_succession::removed_from_account(service, me));
        if removed != self.removed {
            if let Some(epoch) = removed {
                println!("serve: removed from the account successor_epoch={epoch}");
            }
            self.removed = removed;
        }
        Ok(())
    }

    /// Prints whether the account has gone quiet, once it has been read.
    fn print_quiet(&mut self, account: &SyncAccountStatus) {
        let Some(read_at) = account.last_read_ms else {
            return;
        };
        let since = match self.account_read {
            Some((at, since)) if at == read_at => since,
            _ => tokio::time::Instant::now(),
        };
        self.account_read = Some((read_at, since));
        let quiet = since.elapsed() >= ACCOUNT_QUIET
            && !account.problems.contains(&SyncAccountProblem::Incomplete);
        if self.account_quiet != Some(quiet) {
            println!("serve: account quiet={quiet}");
            self.account_quiet = Some(quiet);
        }
    }
}

/// How the run is asked to let its vault go.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Release {
    /// Once any other current device holds the release.
    Here,
    /// Once one that says it holds this device's present copy does.
    IfHeldElsewhere,
}

/// Lets the vault go through the core's `release_and_remove` (or
/// `release_if_held_elsewhere`), asking again
/// while the fleet hasn't been read enough, as a client does, then keeps
/// the copy aside: only once the call returns, so only once another device
/// says it holds the release. If by the read since no other device still
/// has a copy, as each may have let its own go at the same moment, it stays
/// in place. Says whether the vault was let go; a refusal is printed and
/// moves nothing.
async fn release(
    serve: &Serve,
    service: &SyncService,
    asked: Release,
    session: &mut Option<Session>,
) -> Result<bool> {
    ensure_place_aside(serve)?;
    let deadline = tokio::time::Instant::now() + SYNC_WAIT;
    let released = loop {
        let answer = match asked {
            Release::Here => service.release_and_remove(VAULT_ID.to_owned()).await,
            Release::IfHeldElsewhere => {
                let present_head = copy_head(fs::read(&serve.vault)?);
                service
                    .release_if_held_elsewhere(VAULT_ID.to_owned(), present_head)
                    .await
            }
        };
        match answer {
            Err(SyncVerbError::FleetUnread) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(SYNC_POLL).await;
            }
            released => break released,
        }
    };
    match released {
        Ok(removal) => {
            println!("serve: released ({removal:?})");
            let mirror_needed = close_let_go(serve, service, session.take()).await?;
            let last_copy = last_copy(serve, service)?.context("the fleet lists no such vault")?;
            if is_elsewhere(&last_copy) {
                keep_copy_aside(serve, mirror_needed)?;
            } else {
                println!("serve: copy kept, no other device has one");
            }
            Ok(true)
        }
        Err(error) => {
            println!("serve: release refused ({error:?})");
            Ok(false)
        }
    }
}

/// Whether another device has a copy of the vault.
fn is_elsewhere(last_copy: &FleetLastCopy) -> bool {
    !matches!(last_copy, FleetLastCopy::OnlyHere)
}

/// Whether another device has this device's present copy of the vault.
fn is_up_to_date_elsewhere(last_copy: &FleetLastCopy) -> bool {
    matches!(
        last_copy,
        FleetLastCopy::Elsewhere {
            up_to_date_elsewhere: true,
            ..
        }
    )
}

/// Where the vault's other copies are by the latest fleet read, if that
/// lists the vault this device names.
fn last_copy(serve: &Serve, service: &SyncService) -> Result<Option<FleetLastCopy>> {
    let (Some(read), Some(id)) = (service.account_status().read, named(&serve.device)?) else {
        return Ok(None);
    };
    if !read.vaults.iter().any(|vault| vault.vault_id == id) {
        return Ok(None);
    }
    let last_copy = read.copies.last_copy(
        id,
        device_keys(&serve.device)?.device_id(),
        copy_head(fs::read(&serve.vault)?),
    )?;
    Ok(Some(last_copy))
}

/// Adopts each changed KDF setting the core says to adopt without asking,
/// from the loop's save point (the client's file-write funnel), showing
/// nothing: one of the account's own devices made it stronger. A failed
/// adoption is reported; the core then has the change wait for the user.
async fn adopt_unasked(serve: &Serve, service: &SyncService) -> Result<()> {
    let unasked: Vec<_> = service
        .status(VAULT_ID.to_owned())?
        .kdf_changes
        .into_iter()
        .filter(|change| change.adopt_without_asking)
        .collect();
    for change in unasked {
        match service
            .adopt_peer_kdf(
                VAULT_ID.to_owned(),
                change.owner_device_id,
                change.hash,
                serve.vault.to_string_lossy().into_owned(),
                Some(dir_in(&serve.device, SAVE_TEMP_DIR)?),
            )
            .await
        {
            Ok(outcome) => println!("serve: adopted kdf unasked ({outcome:?})"),
            // Nothing was tried; the next pass tries again.
            Err(SyncVerbError::VaultBusy) => println!("serve: vault busy, kdf adoption later"),
            Err(error) => println!("serve: unasked kdf adoption failed ({error:?})"),
        }
    }
    Ok(())
}

/// Answers what the run is to answer for the user about changed KDF settings:
/// declines each that waits for them, or asks to be asked again about an
/// account declined before.
async fn answer_kdf(serve: &Serve, service: &SyncService) -> Result<()> {
    let status = service.status(VAULT_ID.to_owned())?;
    if serve.decline_kdf {
        for change in (status.kdf_changes.iter()).filter(|change| !change.adopt_without_asking) {
            match service
                .decline_peer_kdf(
                    VAULT_ID.to_owned(),
                    change.owner_device_id.clone(),
                    change.hash.clone(),
                )
                .await
            {
                Ok(()) => println!("serve: declined kdf"),
                // The device has written another copy since; the next pass
                // answers for that one.
                Err(SyncVerbError::NoSuchKdfChange) => {
                    println!("serve: kdf change replaced, declining later");
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
    if serve.ask_kdf_again {
        for problem in &status.problems {
            if let keys_ffi::SyncProblem::PeerCopyRefused {
                owner_device_id,
                kind: keys_ffi::SyncRefusalKind::KdfDeclined,
            } = problem
            {
                service
                    .ask_about_peer_kdf_again(VAULT_ID.to_owned(), owner_device_id.clone())
                    .await?;
                println!("serve: asked to be asked about kdf again");
            }
        }
    }
    Ok(())
}

/// Puts the vault into the account's index, asking again while the fleet
/// hasn't been read enough, as a client does, then keeps the vault's id and
/// names it. A refusal is printed and the run goes on syncing, as a client
/// tells the user and keeps the vault as it is.
async fn index_vault(serve: &Serve, service: &SyncService) -> Result<()> {
    let account = PairingAccountKeys::from_stored(read(&serve.device, ACCOUNT_FILE)?)?;
    let my_key = DeviceVaultKey::from_stored(read(&serve.device, DEVICE_VAULT_FILE)?)?;
    // Asked once the service has read the fleet document in full, as a
    // client offers the act only once its first complete read shows.
    let deadline = tokio::time::Instant::now() + SYNC_WAIT;
    while !crate::sync_account::read_in_full(service) {
        if tokio::time::Instant::now() >= deadline {
            bail!("the fleet document was never read");
        }
        tokio::time::sleep(SYNC_POLL).await;
    }
    // The vault is named by the id the first ask gives, and the next ask
    // indexes it under that id.
    loop {
        match service
            .index_vault(
                VAULT_ID.to_owned(),
                Arc::clone(&account),
                Arc::clone(&my_key),
            )
            .await
        {
            Ok(SyncIndexOutcome::Indexed { fleet_vault_id }) => {
                name(serve, service, &fleet_vault_id).await?;
                break;
            }
            Ok(SyncIndexOutcome::ToName { fleet_vault_id }) => {
                if tokio::time::Instant::now() >= deadline {
                    bail!("the vault was never indexed under the id it was given");
                }
                name(serve, service, &fleet_vault_id).await?;
            }
            Err(SyncVerbError::FleetUnread) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(SYNC_POLL).await;
            }
            Err(error) => {
                println!("serve: indexing refused ({error:?})");
                return Ok(());
            }
        }
    }
    println!("serve: vault indexed");
    Ok(())
}

/// Signs the vault the account indexes, by the id kept here, `epoch` on a
/// document nobody syncs, made for this and thrown away, with the account
/// identity key alone, carrying no proof of the move, and writes it into the
/// fleet document, once the fleet has been read in full. A device reading it sees the vault moved
/// on and stops publishing, with nothing to take up.
async fn move_vault_unproven(
    serve: &Serve,
    service: &SyncService,
    epoch: UnprovenEpoch,
) -> Result<()> {
    let account = PairingAccountKeys::from_stored(read(&serve.device, ACCOUNT_FILE)?)?;
    let fleet_vault = named(&serve.device)?.context("the vault isn't indexed here")?;
    let deadline = tokio::time::Instant::now() + SYNC_WAIT;
    let indexed_epoch = loop {
        let indexed = crate::sync_account::read_in_full(service)
            .then(|| service.account_status().read)
            .flatten()
            .and_then(|read| {
                read.vaults
                    .iter()
                    .find(|vault| vault.vault_id == fleet_vault)
                    .map(|vault| vault.epoch)
            });
        if let Some(epoch) = indexed {
            break epoch;
        }
        if tokio::time::Instant::now() >= deadline {
            bail!("the fleet never showed the vault indexed");
        }
        tokio::time::sleep(SYNC_POLL).await;
    };
    let next = match epoch {
        UnprovenEpoch::Next => indexed_epoch
            .checked_add(1)
            .context("no epoch above the vault's")?,
        UnprovenEpoch::Highest => u64::MAX,
    };
    // Nobody syncs the document, so no keyfile or password of any vault is
    // moved to it, and the secrets made with the epoch are never written.
    let nobody = crate::account_net::Device::start("nobody").await?;
    let doc = nobody.node.create_doc().await?;
    let ticket = nobody.node.share_doc(doc, true).await?;
    let signed = account.sign_vault_epoch(
        fleet_vault,
        ticket.into_bytes(),
        next,
        keys_ffi::generate_keyfile()?,
        b"no vault's password".to_vec(),
        nobody.enrol(&account)?,
    )?;
    nobody.node.shutdown().await?;
    service
        .write_fleet(FleetRecordInput::VaultEpoch {
            vault_epoch: signed.vault_epoch,
        })
        .await?;
    println!("serve: moved the vault unproven epoch={next}");
    Ok(())
}

/// Takes this device's part in the vault, which the fleet indexes, and
/// keeps and names its id. Says whether it's done until the next unlock
/// or move: not while the core asks to be asked again, nor once it gave
/// the vault's id to name first (the next pass takes part, named), nor
/// until another device has switched the vault on for this one. Prints what
/// came of it when that isn't `last`.
async fn take_part(
    serve: &Serve,
    service: &SyncService,
    last: &mut Option<&'static str>,
) -> Result<bool> {
    let my_key = DeviceVaultKey::from_stored(read(&serve.device, DEVICE_VAULT_FILE)?)?;
    match service.take_part(my_key).await {
        Ok(taken) => {
            for vault in taken.indexed.iter().chain(&taken.to_name) {
                name(serve, service, &vault.fleet_vault_id).await?;
            }
            let listed = |vaults: &[String]| vaults.iter().any(|v| v == VAULT_ID);
            if listed(&taken.later) || taken.to_name.iter().any(|v| v.vault_id == VAULT_ID) {
                return Ok(false);
            }
            let not_switched_on = listed(&taken.not_switched_on);
            let part = if listed(&taken.password_differs) {
                PASSWORD_DIFFERS
            } else if taken.indexed.iter().any(|v| v.vault_id == VAULT_ID) {
                "took part"
            } else if not_switched_on {
                "held but not switched on"
            } else if listed(&taken.unusable) {
                "taking part left the vault out (unusable)"
            } else if listed(&taken.keyfile_changed) {
                "taking part left the vault out (keyfile changed)"
            } else {
                "taking part left the vault out"
            };
            // Asked over and over only while it waits to be switched on.
            if !not_switched_on || *last != Some(part) {
                println!("serve: {part}");
            }
            *last = Some(part);
            Ok(!not_switched_on)
        }
        Err(
            SyncVerbError::FleetUnread
            | SyncVerbError::MoveInFlight
            | SyncVerbError::NodeUnavailable { .. },
        ) => Ok(false),
        Err(error) => {
            println!("serve: taking part refused ({error:?})");
            Ok(true)
        }
    }
}

/// What a run has done about the re-key its vault was moved by.
#[derive(Default, PartialEq, Eq)]
enum Rekeying {
    /// Nothing yet, or the core asks to be asked again.
    #[default]
    Due,
    /// Nothing more to do until the account moves the vault again.
    Settled,
    /// Refused by what the account showed when it had last been read in
    /// full: asked again once it is read again. A move offered to the user
    /// stands for that read only, as a later one may hold a later move; and a
    /// device left out of the re-key may be switched on again.
    UntilRead { read_at: Option<u64> },
}

impl Rekeying {
    /// Takes the re-key up once the account moved the vault, as a client
    /// does. `None` with nothing to do.
    async fn step(
        &mut self,
        serve: &Serve,
        service: &SyncService,
        keys: &Keys,
        session: &mut Option<Session>,
    ) -> Result<Option<RekeyStep>> {
        let moved_on = matches!(
            service.status(VAULT_ID.to_owned())?.publish,
            SyncPublishStatus::MovedOn
        );
        if !moved_on {
            *self = Self::default();
            return Ok(None);
        }
        let read_at = service.account_status().last_read_ms;
        if session.is_none() || *self == Self::Settled || *self == (Self::UntilRead { read_at }) {
            return Ok(None);
        }
        let step = take_up_rekey(serve, service, keys, session).await?;
        *self = match step {
            RekeyStep::Settled | RekeyStep::CutShort => Self::Settled,
            RekeyStep::AskAgain => Self::Due,
            RekeyStep::AskNextRead => Self::UntilRead { read_at },
        };
        Ok(Some(step))
    }
}

/// Where taking up a re-key left the run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RekeyStep {
    /// Taken up or refused: nothing more to do until the account moves the
    /// vault again.
    Settled,
    /// The core asks to be asked again.
    AskAgain,
    /// Refused for want of a proof, and offered to the user, or for want of
    /// secrets sealed to this device: asked again once the account is read
    /// again.
    AskNextRead,
    /// Left part-way, as `--unrecorded` (taken up, its document kept
    /// nowhere) or `--unjoined` asks: the run ends.
    CutShort,
}

/// The vault to write off by the id in the account that the file at `path`
/// holds, if one is named.
fn written_off_vault(path: Option<&Path>) -> Result<Vec<Vec<u8>>> {
    path.map(|path| {
        let id = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        unhex(id.trim()).with_context(|| format!("a vault id in {}", path.display()))
    })
    .into_iter()
    .collect()
}

/// The id of the vault the account indexes, kept here, when a move acts
/// on it (re-keys it, or writes it off).
fn moved_vault(device: &Path, acts: bool) -> Result<Option<Vec<u8>>> {
    if !acts {
        return Ok(None);
    }
    named(device)?
        .context("no vault to move: the vault isn't indexed here")
        .map(Some)
}

/// Offers the user the re-key that isn't proven to `device`, and keeps which
/// move it was.
async fn offer_rekey(
    device: &Path,
    service: &SyncService,
    my_key: Arc<DeviceVaultKey>,
) -> Result<()> {
    match service.rekey_offer(VAULT_ID.to_owned(), my_key).await {
        Ok(offer) => {
            let moved = &offer.moved;
            let kept = format!(
                "{}\n{}\n{}\n{}\n",
                moved.epoch,
                hex(&moved.doc_id),
                hex(&moved.keyfile_commitment),
                hex(&moved.holder_proof)
            );
            write_whole(&device.join(OFFER_FILE), kept.as_bytes())?;
            let by: Vec<String> = offer.device_ids.iter().map(|id| hex(id)).collect();
            println!(
                "serve: re-key offered epoch={} by={}",
                moved.epoch,
                by.join(",")
            );
        }
        Err(error) => println!("serve: no re-key to offer ({error:?})"),
    }
    Ok(())
}

/// The move `device` last offered the user.
fn kept_offer(device: &Path) -> Result<SyncOfferedMove> {
    let kept = fs::read_to_string(device.join(OFFER_FILE)).context("no re-key was offered")?;
    let mut lines = kept.lines();
    let mut line = || lines.next().context("the kept offer is cut short");
    Ok(SyncOfferedMove {
        epoch: line()?.parse()?,
        doc_id: unhex(line()?)?,
        keyfile_commitment: unhex(line()?)?,
        holder_proof: unhex(line()?)?,
    })
}

/// Takes up a re-key of the vault, as a client does once its status says
/// the account moved it: opens the new keyfile and the password sealed to
/// this device, changes the vault to them (the engine detached first, so
/// nothing is saved under the old ones after) and keeps the keyfile at
/// `--keyfile`, the old one aside, then joins the new document, keeps and
/// names it, and lets the old keyfile go. The session is closed by the
/// re-key and reopened by the next pass under the new ones.
async fn take_up_rekey(
    serve: &Serve,
    service: &SyncService,
    keys: &Keys,
    session: &mut Option<Session>,
) -> Result<RekeyStep> {
    let my_key = DeviceVaultKey::from_stored(read(&serve.device, DEVICE_VAULT_FILE)?)?;
    let mut vouch = None;
    let mut refused = RekeyStep::Settled;
    let mut opened = service
        .rekeyed_factors(
            VAULT_ID.to_owned(),
            Arc::clone(&my_key),
            previous_keyfile(serve)?,
        )
        .await;
    if let Err(SyncVerbError::RekeyRefused {
        reason: SyncRekeyRefused::MoveUnproven,
    }) = opened
    {
        if let Some((device, code)) = &serve.vouch {
            println!("serve: vouching for a re-key that isn't proven here");
            let given = rekey_vouch(serve, device, code)?;
            vouch = Some(given.clone());
            opened = service
                .vouched_rekey_factors(
                    VAULT_ID.to_owned(),
                    Arc::clone(&my_key),
                    given,
                    typed_password(serve),
                )
                .await;
        } else {
            offer_rekey(&serve.device, service, Arc::clone(&my_key)).await?;
            refused = RekeyStep::AskNextRead;
        }
    }
    let sealed = match opened {
        Ok(sealed) => sealed,
        Err(SyncVerbError::FleetUnread | SyncVerbError::MoveInFlight) => {
            return Ok(RekeyStep::AskAgain);
        }
        Err(error) => {
            println!("serve: re-key refused ({error:?})");
            if left_out(&error) {
                refused = RekeyStep::AskNextRead;
            }
            return Ok(refused);
        }
    };
    // Nothing more goes to the document the account moved the vault off, a
    // ticket to pair another device to it included.
    match service.share_ticket(VAULT_ID.to_owned()).await {
        Ok(_) => println!("serve: shared a moved-off document"),
        Err(error) => println!("serve: share refused ({error:?})"),
    }
    let factors = keys.sealed(sealed)?;
    say_whose_password(serve, service, keys, &factors, Arc::clone(&my_key)).await?;
    if keys.factors() != factors {
        change_to_rekey(serve, service, keys, session, factors).await?;
    }
    if serve.unjoined {
        println!("serve: re-key not joined");
        return Ok(RekeyStep::CutShort);
    }
    let taken_up = match vouch {
        Some(vouch) => {
            service
                .take_up_vouched_rekey(VAULT_ID.to_owned(), my_key, vouch)
                .await
        }
        None => {
            service
                .take_up_rekey(VAULT_ID.to_owned(), my_key, previous_keyfile(serve)?)
                .await
        }
    };
    match taken_up {
        Ok(_) if serve.recording == Recording::Lose => {
            println!("serve: doc not recorded");
            Ok(RekeyStep::CutShort)
        }
        Ok(doc) => keep_rekeyed_doc(serve, service, doc)
            .await
            .map(|()| RekeyStep::Settled),
        Err(
            SyncVerbError::FleetUnread
            | SyncVerbError::MoveInFlight
            | SyncVerbError::KeyUnavailable
            | SyncVerbError::PairingInFlight
            | SyncVerbError::NodeUnavailable { .. },
        ) => Ok(RekeyStep::AskAgain),
        // Nobody reached is on the new document. A device back after a time
        // away may have read of an older re-key, whose document the others
        // have left; asked again, the core gives the one its latest read
        // shows.
        Err(SyncVerbError::Transport { failure }) => {
            println!("serve: the re-key's document not joined yet ({failure:?})");
            Ok(RekeyStep::AskAgain)
        }
        Err(error) => {
            println!("serve: taking up the re-key refused ({error:?})");
            Ok(RekeyStep::Settled)
        }
    }
}

/// Says which device's password a re-key's `factors` bring, for the user to be
/// told before the vault here changes to it: where it isn't the one the copy
/// opens with, unless this device chose it, and where the re-key overtook a
/// change of this device's.
async fn say_whose_password(
    serve: &Serve,
    service: &SyncService,
    keys: &Keys,
    factors: &Factors,
    my_key: Arc<DeviceVaultKey>,
) -> Result<()> {
    match rekeys_password(&serve.device, &factors.password)? {
        RekeysPassword::ChosenHere => return Ok(()),
        RekeysPassword::NoChangeHere if keys.factors().password == factors.password => {
            return Ok(());
        }
        RekeysPassword::NoChangeHere => {}
        RekeysPassword::OvertookAChange => {
            println!("serve: the new password was overtaken by the re-key");
        }
    }
    let offer = service.rekey_offer(VAULT_ID.to_owned(), my_key).await?;
    let from: Vec<String> = offer.device_ids.iter().map(|id| hex(id)).collect();
    println!("serve: the re-key's password is from {}", from.join(","));
    Ok(())
}

/// Changes the open vault to a re-key's `factors`, the engine detached first.
async fn change_to_rekey(
    serve: &Serve,
    service: &SyncService,
    keys: &Keys,
    session: &mut Option<Session>,
    factors: Factors,
) -> Result<()> {
    service.detach_engine(VAULT_ID.to_owned())?;
    let open = session
        .take()
        .context("a re-key is taken up only while the vault is unlocked")?;
    change_factors(serve, keys, open, factors).await?;
    println!("serve: vault changed to the re-key's keyfile");
    Ok(())
}

/// Whether a re-key was refused because this device was sealed nothing at it.
fn left_out(error: &SyncVerbError) -> bool {
    matches!(
        error,
        SyncVerbError::RekeyRefused {
            reason: SyncRekeyRefused::NotSealedHere,
        }
    )
}

/// The user's word for the move the last run offered, given for `device`,
/// whose code they typed.
fn rekey_vouch(serve: &Serve, device: &Path, code: &str) -> Result<SyncRekeyVouch> {
    Ok(SyncRekeyVouch {
        moved: kept_offer(&serve.device)?,
        device_id: device_id_at(device)?,
        code: code.to_owned(),
    })
}

/// Keeps and names the document a re-key was taken up onto, and lets go of
/// the keyfile kept aside until then.
async fn keep_rekeyed_doc(serve: &Serve, service: &SyncService, doc: Vec<u8>) -> Result<()> {
    write_whole(&serve.device.join(DOC_FILE), hex(&doc).as_bytes())?;
    service
        .set_desired(vec![wanted(Some(doc.clone()), named(&serve.device)?)])
        .await?;
    drop_left_keyfiles(serve)?;
    drop_aside(&serve.device)?;
    println!("serve: took up re-key doc {}", hex(&doc));
    Ok(())
}

/// Changes the vault `open` holds to `factors`, and keeps the keyfile at
/// `--keyfile`. The new keyfile is kept beside the old before the vault
/// changes, and takes the old one's place only after: a stop part-way leaves
/// a vault that opens with one of the two. The old one stays aside as the
/// one this device's present document opens with, unless one is there
/// already: a re-key taken up part-way, which this one overtook.
async fn change_factors(serve: &Serve, keys: &Keys, open: Session, factors: Factors) -> Result<()> {
    let path = kept_keyfile(serve)?;
    let keyfile = factors.keyfile.clone().context("a vault with no keyfile")?;
    let aside = kept_aside(serve)?;
    if let (false, Some(present)) = (aside.exists(), keys.factors().keyfile) {
        write_whole(&aside, &present)?;
    }
    let staged = self::aside(path, STAGED_SUFFIX);
    write_whole(&staged, &keyfile)?;
    open.finish().await?;
    open.rekey(factors.password.clone(), Some(keyfile)).await?;
    fs::rename(&staged, path).with_context(|| format!("putting {} in place", staged.display()))?;
    keys.set(factors);
    Ok(())
}

/// The file beside the keyfile at `path` named with `suffix`.
fn aside(path: &Path, suffix: &str) -> PathBuf {
    PathBuf::from(format!("{}{suffix}", path.display()))
}

/// The keyfile the document this device still syncs on opened with, if a
/// re-key taken up part-way changed the vault from it.
fn previous_keyfile(serve: &Serve) -> Result<Option<Vec<u8>>> {
    let file = kept_aside(serve)?;
    if !file.exists() {
        return Ok(None);
    }
    Ok(Some(fs::read(file)?))
}

/// Where the keyfile the vault opened with on the document this device keeps
/// it on is kept aside. The name has the document's id, so one left behind by
/// a run that ended before deleting it is never taken for a later document's.
fn kept_aside(serve: &Serve) -> Result<PathBuf> {
    let doc_file = serve.device.join(DOC_FILE);
    let doc = if doc_file.exists() {
        fs::read_to_string(doc_file)?
    } else {
        String::new()
    };
    let suffix = format!("{PREVIOUS_SUFFIX}{}", doc.trim());
    Ok(aside(kept_keyfile(serve)?, &suffix))
}

/// Lets the keyfiles kept aside for documents this device has left go, once
/// it keeps the one it syncs on.
fn drop_left_keyfiles(serve: &Serve) -> Result<()> {
    let Some(path) = &serve.keyfile_path else {
        return Ok(());
    };
    let present = kept_aside(serve)?;
    let named = aside(path, PREVIOUS_SUFFIX);
    let beside = named.parent().context("a keyfile with no folder")?;
    for file in fs::read_dir(beside)? {
        let file = file?.path();
        let kept = file.to_string_lossy();
        if kept.starts_with(&*named.to_string_lossy()) && file != present {
            fs::remove_file(&file).with_context(|| format!("deleting {}", file.display()))?;
        }
    }
    Ok(())
}

/// The vault's password as the user types it, if this run has them do so.
fn typed_password(serve: &Serve) -> Option<Vec<u8>> {
    serve
        .typed_password
        .as_ref()
        .map(|typed| typed.as_bytes().to_vec())
}

/// Where the vault's keyfile is kept: `--keyfile`.
fn kept_keyfile(serve: &Serve) -> Result<&Path> {
    serve
        .keyfile_path
        .as_deref()
        .context("keeping the vault's keyfile needs --keyfile")
}

/// Switches the vault on for the device whose directory is `member`, by the
/// device id this device knows it by from pairing, once the fleet lists it.
/// Says whether it's settled: not while the core asks to be asked again.
async fn switch_on(serve: &Serve, service: &SyncService, member: &Path) -> Result<bool> {
    let member = device_id_at(member)?;
    let listed = service.account_status().read.is_some_and(|read| {
        read.devices
            .iter()
            .any(|device| device.enrolment.device_id == member)
    });
    if !listed {
        return Ok(false);
    }
    let my_key = DeviceVaultKey::from_stored(read(&serve.device, DEVICE_VAULT_FILE)?)?;
    match service.switch_on(VAULT_ID.to_owned(), member, my_key).await {
        Ok(switched) => {
            println!("serve: switched on {switched:?}");
            Ok(true)
        }
        Err(
            SyncVerbError::FleetUnread
            | SyncVerbError::MoveInFlight
            | SyncVerbError::KeyUnavailable
            | SyncVerbError::NodeUnavailable { .. },
        ) => Ok(false),
        Err(error) => {
            println!("serve: switch on refused ({error:?})");
            Ok(true)
        }
    }
}

/// How many of `--switch-on` and whether `--switch-off` are settled since
/// this device last took its part, and the switch-off refusal last printed for this
/// device, so each is printed once.
#[derive(Default)]
struct Switching {
    on: usize,
    off: bool,
    waiting: Option<String>,
}

impl Switching {
    /// Asks again for each not yet settled, then acts on a switch-off for
    /// this device. Says whether the vault went.
    async fn settle(
        &mut self,
        serve: &Serve,
        service: &SyncService,
        session: &mut Option<Session>,
    ) -> Result<bool> {
        while let Some(member) = serve.switch_on.get(self.on) {
            if !switch_on(serve, service, member).await? {
                break;
            }
            self.on += 1;
        }
        if !self.off {
            self.off = switch_off(serve, service).await?;
        }
        self.act_on_switch_off(serve, service, session).await
    }
}

/// Where a copy let go is kept out of sync.
fn switched_off_copy(vault: &Path) -> PathBuf {
    let mut aside = vault.as_os_str().to_owned();
    aside.push(".switched-off");
    PathBuf::from(aside)
}

impl Switching {
    /// Lets the vault go if the core lists it switched off for this device
    /// and its guard allows, keeping the copy aside. Says whether it went.
    async fn act_on_switch_off(
        &mut self,
        serve: &Serve,
        service: &SyncService,
        session: &mut Option<Session>,
    ) -> Result<bool> {
        if session.is_none() {
            return Ok(false);
        }
        let listed = match service.switched_off().await {
            Ok(vaults) => vaults.iter().any(|vault| vault == VAULT_ID),
            Err(
                SyncVerbError::FleetUnread
                | SyncVerbError::MoveInFlight
                | SyncVerbError::NodeUnavailable { .. },
            ) => false,
            Err(error) => bail!("listing the vaults switched off here refused ({error:?})"),
        };
        if !listed {
            return Ok(false);
        }
        ensure_place_aside(serve)?;
        // Read once the loop has saved what the engine owed the file: the
        // copy this device would publish now.
        let present_head = copy_head(fs::read(&serve.vault)?);
        match service
            .release_switched_off(VAULT_ID.to_owned(), present_head)
            .await
        {
            Ok(removal) => {
                println!("serve: switched off here ({removal:?})");
                let mirror_needed = close_let_go(serve, service, session.take()).await?;
                keep_copy_aside(serve, mirror_needed)?;
                Ok(true)
            }
            Err(
                SyncVerbError::FleetUnread
                | SyncVerbError::MoveInFlight
                | SyncVerbError::ReleaseInFlight
                | SyncVerbError::ReleaseUnseen
                | SyncVerbError::NodeUnavailable { .. },
            ) => Ok(false),
            Err(SyncVerbError::SwitchOffRefused { reason }) => {
                let waiting = format!("{reason:?}");
                if self.waiting.as_ref() != Some(&waiting) {
                    println!("serve: switch-off waits ({waiting})");
                    self.waiting = Some(waiting);
                }
                Ok(false)
            }
            Err(error) => bail!("letting the switched-off vault go refused ({error:?})"),
        }
    }
}

/// Switches the vault off for the device whose directory `--switch-off`
/// names, if any, by writing a switch intent for it to the fleet document,
/// once the fleet lists it. Says whether it's settled: not while the fleet
/// asks to be written again.
async fn switch_off(serve: &Serve, service: &SyncService) -> Result<bool> {
    let Some(member) = &serve.switch_off else {
        return Ok(true);
    };
    let member = device_id_at(member)?;
    let listed = service.account_status().read.is_some_and(|read| {
        read.devices
            .iter()
            .any(|device| device.enrolment.device_id == member)
    });
    let Some(vault_id) = named(&serve.device)? else {
        return Ok(false);
    };
    if !listed {
        return Ok(false);
    }
    match service.write_switch(vault_id, member.clone(), false).await {
        Ok(()) => {
            println!("serve: switch-off written");
            Ok(true)
        }
        Err(
            SyncVerbError::FleetUnread
            | SyncVerbError::MoveInFlight
            | SyncVerbError::NodeUnavailable { .. },
        ) => Ok(false),
        Err(error) => {
            println!("serve: switch-off refused ({error:?})");
            Ok(true)
        }
    }
}

/// Takes up the vault the account switches on for this device, as a client
/// does once the app is unlocked: names it by its id in the account with no
/// document yet, opens the keyfile and password sealed to this device,
/// changes this device's own copy to them and keeps the keyfile at
/// `--keyfile`, then joins the
/// vault's document and keeps and names it. A refusal of the
/// factors is printed. Says whether it kept the document: not refused, nor
/// with `--unrecorded`.
async fn take_up_switch_on(serve: &Serve, service: &SyncService, keys: &Keys) -> Result<bool> {
    let my_key = DeviceVaultKey::from_stored(read(&serve.device, DEVICE_VAULT_FILE)?)?;
    let deadline = tokio::time::Instant::now() + SYNC_WAIT;
    let retry = |error: &SyncVerbError| {
        matches!(
            error,
            SyncVerbError::FleetUnread
                | SyncVerbError::MoveInFlight
                | SyncVerbError::KeyUnavailable
                | SyncVerbError::PairingInFlight
                | SyncVerbError::NodeUnavailable { .. }
        ) && tokio::time::Instant::now() < deadline
    };
    service.set_desired(Vec::new()).await?;
    if serve.add_back {
        add_back(serve, service, &retry).await?;
    }
    let fleet_vault = loop {
        match service.switched_on().await {
            Ok(vaults) if !vaults.is_empty() => {
                println!("serve: switched on here {}", vaults.len());
                // The one the device knew the vault by before, if it's there.
                let known = named(&serve.device)?.filter(|known| vaults.contains(known));
                break known.unwrap_or_else(|| vaults[0].clone());
            }
            Ok(_) if tokio::time::Instant::now() < deadline => {}
            Ok(_) => bail!("no vault was switched on for this device"),
            Err(error) if retry(&error) => {}
            Err(error) => bail!("listing the vaults switched on here refused ({error:?})"),
        }
        tokio::time::sleep(SYNC_POLL).await;
    };
    write_whole(
        &serve.device.join(FLEET_VAULT_FILE),
        hex(&fleet_vault).as_bytes(),
    )?;
    service
        .set_desired(vec![wanted(None, Some(fleet_vault.clone()))])
        .await?;
    let sealed = loop {
        match service
            .switched_on_factors(
                VAULT_ID.to_owned(),
                Arc::clone(&my_key),
                typed_password(serve),
            )
            .await
        {
            Ok(sealed) => break sealed,
            Err(error) if retry(&error) => tokio::time::sleep(SYNC_POLL).await,
            Err(error) => {
                println!("serve: switch-on refused ({error:?})");
                return Ok(false);
            }
        }
    };
    let (present, factors) = (keys.factors(), keys.sealed(sealed)?);
    if present == factors {
        // Taken already.
    } else if serve.vault.exists() {
        let open = keys.open(&serve.vault).await?;
        change_factors(serve, keys, open, factors).await?;
        println!("serve: vault changed to the switch-on's keyfile");
    } else {
        if present.keyfile.is_none() {
            let keyfile = factors.keyfile.as_deref().unwrap_or_default();
            write_whole(kept_keyfile(serve)?, keyfile)?;
            println!("serve: kept the switch-on's keyfile");
        } else if present.keyfile != factors.keyfile {
            bail!("--keyfile holds another keyfile, and no vault at --vault opens with it");
        }
        keys.set(factors);
    }
    let doc = loop {
        match service
            .take_up_switch_on(VAULT_ID.to_owned(), Arc::clone(&my_key))
            .await
        {
            Ok(doc) => break doc,
            Err(error) if retry(&error) => tokio::time::sleep(SYNC_POLL).await,
            Err(error) => bail!("taking up the switch-on refused ({error:?})"),
        }
    };
    if serve.recording == Recording::Lose {
        println!("serve: doc not recorded");
        return Ok(false);
    }
    write_whole(&serve.device.join(DOC_FILE), hex(&doc).as_bytes())?;
    service
        .set_desired(vec![wanted(Some(doc.clone()), Some(fleet_vault))])
        .await?;
    drop_left_keyfiles(serve)?;
    println!("serve: took up switch-on doc {}", hex(&doc));
    Ok(true)
}

/// Keeps `fleet_vault` as the vault's id in the account and names it in the
/// list, unless it's the one kept already.
async fn name(serve: &Serve, service: &SyncService, fleet_vault: &[u8]) -> Result<()> {
    if named(&serve.device)?.as_deref() == Some(fleet_vault) {
        return Ok(());
    }
    write_whole(
        &serve.device.join(FLEET_VAULT_FILE),
        hex(fleet_vault).as_bytes(),
    )?;
    let doc = unhex(fs::read_to_string(serve.device.join(DOC_FILE))?.trim())?;
    service
        .set_desired(vec![wanted(Some(doc), Some(fleet_vault.to_vec()))])
        .await?;
    Ok(())
}

/// Writes this device's own switch-on for the vault a switch-off stands
/// for here, as a client does when the user adds the vault back: once the
/// fleet read lists one, by its id in the account.
async fn add_back(
    serve: &Serve,
    service: &SyncService,
    retry: &impl Fn(&SyncVerbError) -> bool,
) -> Result<()> {
    let me = device_keys(&serve.device)?.device_id();
    let deadline = tokio::time::Instant::now() + SYNC_WAIT;
    loop {
        let switched_off = service.account_status().read.and_then(|read| {
            read.vaults
                .into_iter()
                .find(|vault| {
                    vault
                        .switches
                        .iter()
                        .any(|switch| switch.device_id == me && !switch.on)
                })
                .map(|vault| vault.vault_id)
        });
        match switched_off {
            Some(vault_id) => match service.write_switch(vault_id, me.clone(), true).await {
                Ok(()) => {
                    println!("serve: added back");
                    return Ok(());
                }
                Err(error) if retry(&error) => {}
                Err(error) => bail!("adding the vault back refused ({error:?})"),
            },
            None if tokio::time::Instant::now() < deadline => {}
            None => bail!("no vault is switched off for this device"),
        }
        tokio::time::sleep(SYNC_POLL).await;
    }
}

/// The switch intents the account's fleet read holds for the vault, by its
/// id in the account (a device a re-key left out keeps an older document):
/// how many say off, and what the one for this device says. None while
/// there are none, or the device keeps no id for the vault.
fn switches(serve: &Serve, service: &SyncService) -> Result<Option<String>> {
    let Some(fleet_vault) = named(&serve.device)? else {
        return Ok(None);
    };
    let status = service.account_status();
    let Some(vault) = status.read.as_ref().and_then(|read| {
        read.vaults
            .iter()
            .find(|vault| vault.vault_id == fleet_vault)
    }) else {
        return Ok(None);
    };
    if vault.switches.is_empty() {
        return Ok(None);
    }
    let me = device_keys(&serve.device)?.device_id();
    let off = vault.switches.iter().filter(|switch| !switch.on).count();
    let here = match vault.switches.iter().find(|switch| switch.device_id == me) {
        Some(switch) if switch.on => "on",
        Some(_) => "off",
        None => "unset",
    };
    Ok(Some(format!("off={off} here={here}")))
}

/// The vault's id in the account, if the device keeps one.
fn named(device: &Path) -> Result<Option<Vec<u8>>> {
    let file = device.join(FLEET_VAULT_FILE);
    if !file.exists() {
        return Ok(None);
    }
    Ok(Some(unhex(fs::read_to_string(file)?.trim())?))
}

/// What the account's fleet read says of the vault on this run's document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FleetVault {
    /// The run holds no document for the vault.
    NoDocument,
    /// No epoch names the document.
    Unindexed,
    /// An epoch names it; `ready` members can open it, and `released`
    /// devices let it go at that epoch.
    Indexed {
        epoch: u64,
        ready: usize,
        released: usize,
    },
}

impl std::fmt::Display for FleetVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoDocument => write!(f, "no document"),
            Self::Unindexed => write!(f, "unindexed"),
            Self::Indexed {
                epoch,
                ready,
                released,
            } => write!(f, "indexed epoch={epoch} ready={ready} released={released}"),
        }
    }
}

fn fleet_vault(serve: &Serve, service: &SyncService) -> Result<FleetVault> {
    let doc_file = serve.device.join(DOC_FILE);
    let Some(doc) = fs::read_to_string(&doc_file)
        .ok()
        .map(|hex| unhex(hex.trim()))
        .transpose()?
    else {
        return Ok(FleetVault::NoDocument);
    };
    let status = service.account_status();
    let Some(vault) = status
        .read
        .as_ref()
        .and_then(|read| read.vaults.iter().find(|vault| vault.doc_id == doc))
    else {
        return Ok(FleetVault::Unindexed);
    };
    let released = vault
        .holdings
        .iter()
        .filter(|holding| {
            holding.released && holding.epoch == vault.epoch && holding.doc_id == vault.doc_id
        })
        .count();
    let ready = vault
        .members
        .iter()
        .filter(|member| member.state == FleetMemberState::Ready)
        .count();
    Ok(FleetVault::Indexed {
        epoch: vault.epoch,
        ready,
        released,
    })
}

/// Refuses if a copy kept aside earlier has its mirror with it, which may
/// hold what's nowhere else. Asked before the vault is let go: a run that
/// stopped after that would leave a vault no later run could let go.
fn ensure_place_aside(serve: &Serve) -> Result<()> {
    let mirror_aside = crate::mirror_dir_for(&switched_off_copy(&serve.vault));
    anyhow::ensure!(
        !mirror_aside.exists(),
        "a copy kept aside earlier needs its mirror, {}: move both elsewhere first",
        mirror_aside.display()
    );
    Ok(())
}

/// Takes the device's copy of the vault out of sync, as a client does once
/// a release is heard: moves the vault file aside to `<vault>.switched-off`,
/// where a client keeps it recoverable until the user discards it, and
/// deletes the ids it kept, and its mirror unless that's needed: then it
/// goes with the file, and opens with it. A copy kept there earlier is
/// replaced; [`ensure_place_aside`] has seen that it has no such mirror.
fn keep_copy_aside(serve: &Serve, mirror_needed: bool) -> Result<()> {
    let aside = switched_off_copy(&serve.vault);
    fs::rename(&serve.vault, &aside)
        .with_context(|| format!("move {} aside", serve.vault.display()))?;
    let mirror = crate::mirror_dir_for(&serve.vault);
    if mirror_needed {
        fs::rename(&mirror, crate::mirror_dir_for(&aside))
            .with_context(|| format!("move {} aside", mirror.display()))?;
        println!("serve: mirror kept with it");
    } else if mirror.exists() {
        fs::remove_dir_all(&mirror).with_context(|| format!("delete {}", mirror.display()))?;
    }
    fs::remove_file(serve.device.join(DOC_FILE)).context("delete the vault's document id")?;
    let fleet_vault = serve.device.join(FLEET_VAULT_FILE);
    if fleet_vault.exists() {
        fs::remove_file(fleet_vault).context("delete the vault's id in the account")?;
    }
    println!("serve: copy kept aside");
    Ok(())
}

fn wanted(doc: Option<Vec<u8>>, fleet_vault: Option<Vec<u8>>) -> SyncVaultWanted {
    SyncVaultWanted {
        vault_id: VAULT_ID.to_owned(),
        doc_id: doc,
        enabled: true,
        fleet_vault_id: fleet_vault,
    }
}

/// A status as one greppable line: the phase (with its peer count while
/// running), merge, publish, waiting KDF changes (and how many of them are
/// to be adopted unasked) and problems.
fn describe(status: &VaultSyncStatus) -> String {
    let phase = match &status.phase {
        SyncPhase::Running { peers } => {
            let connected = peers.iter().filter(|p| p.connected).count();
            format!("running peers={connected}")
        }
        SyncPhase::Waiting { reason, .. } => format!("waiting({reason:?})"),
        other => format!("{other:?}").to_lowercase(),
    };
    let problems: Vec<String> = status
        .problems
        .iter()
        .map(|p| match p {
            keys_ffi::SyncProblem::MergeFailed { reason, .. } => {
                format!("merge-failed({reason:?})")
            }
            keys_ffi::SyncProblem::PeerCopyRefused { kind, .. } => format!("refused({kind:?})"),
            keys_ffi::SyncProblem::RoundsFailing { .. } => "rounds-failing".to_owned(),
            keys_ffi::SyncProblem::VaultFileUnavailable { reason } => {
                format!("file-unavailable({reason:?})")
            }
            other => format!("{other:?}"),
        })
        .collect();
    format!(
        "{phase} merge={:?} publish={:?} kdf-changes={} unasked={} problems=[{}]",
        status.merge,
        status.publish,
        status.kdf_changes.len(),
        status
            .kdf_changes
            .iter()
            .filter(|change| change.adopt_without_asking)
            .count(),
        problems.join(",")
    )
}

fn describe_node(status: &SyncNodeStatus) -> String {
    let phase = match &status.phase {
        keys_ffi::SyncNodePhase::Bound { .. } => "bound".to_owned(),
        keys_ffi::SyncNodePhase::Waiting { reason, .. } => format!("waiting({reason:?})"),
        other => format!("{other:?}").to_lowercase(),
    };
    format!("{phase} problems={:?}", status.problems)
}

/// `name` inside `dir`, created.
fn dir_in(dir: &Path, name: &str) -> Result<String> {
    let path = dir.join(name);
    fs::create_dir_all(&path).with_context(|| format!("create {}", path.display()))?;
    Ok(path.to_string_lossy().into_owned())
}

/// Writes `bytes` to `path` whole and owner-only (a ticket is the
/// document's write capability): a reader never sees part of it.
pub(crate) fn write_whole(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write as _;
    let mut partial = path.as_os_str().to_owned();
    partial.push(PARTIAL_SUFFIX);
    let partial = PathBuf::from(partial);
    // Made fresh, so a file left at the path keeps no mode of its own.
    match fs::remove_file(&partial) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(e).with_context(|| format!("write {}", path.display()));
        }
        _ => {}
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, SECRET_FILE_MODE);
    options
        .open(&partial)
        .and_then(|mut file| file.write_all(bytes))
        .with_context(|| format!("write {}", path.display()))?;
    fs::rename(&partial, path).with_context(|| format!("write {}", path.display()))
}

/// The text of `path` once it exists.
async fn wait_for_file(path: &Path) -> Result<String> {
    let deadline = tokio::time::Instant::now() + TICKET_WAIT;
    loop {
        if path.exists() {
            return Ok(fs::read_to_string(path)?.trim().to_owned());
        }
        if tokio::time::Instant::now() >= deadline {
            bail!("no ticket at {}", path.display());
        }
        tokio::time::sleep(TICK).await;
    }
}

// ─── the host, as keyhole plays it ──────────────────────────────────────────

/// The vault file, read whole from disk.
struct Files(PathBuf);

impl SyncVaultFiles for Files {
    fn read(&self, _vault_id: String) -> Result<SyncVaultFileSnapshot, SyncVaultFileError> {
        let unavailable = |e: std::io::Error| match e.kind() {
            std::io::ErrorKind::NotFound => SyncVaultFileError::Unavailable,
            std::io::ErrorKind::PermissionDenied => SyncVaultFileError::Denied,
            _ => SyncVaultFileError::Failed { code: HOST_FAILURE },
        };
        let bytes = fs::read(&self.0).map_err(unavailable)?;
        let modified = fs::metadata(&self.0)
            .and_then(|m| m.modified())
            .map_err(unavailable)?;
        let mtime_ms = modified
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_millis()).ok())
            .ok_or(SyncVaultFileError::Failed { code: HOST_FAILURE })?;
        Ok(SyncVaultFileSnapshot {
            size: bytes.len() as u64,
            bytes,
            mtime_ms,
        })
    }
}

/// What the vault opens with.
#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct Factors {
    pub(crate) password: String,
    pub(crate) keyfile: Option<Vec<u8>>,
}

/// The vault's key factors, as this process was given them, and as a re-key
/// or a switch-on it took up changed them.
pub(crate) struct Keys {
    factors: Mutex<Factors>,
}

impl Keys {
    pub(crate) fn factors(&self) -> Factors {
        self.factors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// The same factors with another password.
    pub(crate) fn change_password(&self, password: &str) {
        self.replace(Factors {
            password: password.to_owned(),
            ..self.factors()
        });
    }

    fn set(&self, factors: Factors) {
        if factors.password != self.factors().password {
            println!("serve: took the password sealed in the account");
        }
        self.replace(factors);
    }

    fn replace(&self, factors: Factors) {
        *self
            .factors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = factors;
    }

    /// What the account sealed to this device, with the present password
    /// where it sealed none that opens.
    fn sealed(&self, sealed: SyncSealedFactors) -> Result<Factors> {
        let password = match sealed.password {
            Some(password) => String::from_utf8(password).context("a password that isn't UTF-8")?,
            None => self.factors().password,
        };
        Ok(Factors {
            password,
            keyfile: Some(sealed.keyfile),
        })
    }

    /// Opens the vault with them.
    async fn open(&self, vault: &Path) -> Result<Session> {
        let Factors { password, keyfile } = self.factors();
        Session::open(vault, &password, None, None, keyfile).await
    }
}

impl SyncVaultKeys for Keys {
    fn vault_key(&self, _vault_id: String) -> Result<SyncVaultKeyFactors, SyncVaultKeyError> {
        let Factors { password, keyfile } = self.factors();
        Ok(SyncVaultKeyFactors {
            password: password.into_bytes(),
            keyfile,
        })
    }
}

/// The node's secret and the device's sync keys, from the device directory.
struct Identity(PathBuf);

fn identity_failed(_: anyhow::Error) -> SyncIdentityError {
    SyncIdentityError::Failed { code: HOST_FAILURE }
}

impl SyncIdentityStore for Identity {
    fn load_node_secret(&self) -> Result<Option<Vec<u8>>, SyncIdentityError> {
        if !self.0.join(NODE_IDENTITY_FILE).exists() {
            return Ok(None);
        }
        read(&self.0, NODE_IDENTITY_FILE)
            .map(Some)
            .map_err(identity_failed)
    }

    /// Replaces any secret stored before: forgetting the account gives the
    /// node a new one.
    fn store_node_secret(&self, secret: Vec<u8>) -> Result<(), SyncIdentityError> {
        write_whole(&self.0.join(NODE_IDENTITY_FILE), &secret).map_err(identity_failed)
    }

    fn device_keys(&self) -> Result<Option<Arc<DeviceSyncKeys>>, SyncIdentityError> {
        if !self.0.join(ENROLMENT_FILE).exists() {
            return Ok(None);
        }
        let stored = read(&self.0, DEVICE_SYNC_FILE).map_err(identity_failed)?;
        DeviceSyncKeys::from_stored(stored)
            .map(Some)
            .map_err(|_| SyncIdentityError::Failed { code: HOST_FAILURE })
    }
}

/// The activity log, on stdout.
struct Printer;

impl SyncStatusObserver for Printer {
    fn status_changed(&self, _vault_id: Option<String>) {
        // The run's loop reports status as it changes.
    }

    fn activity(&self, activity: SyncActivity) {
        let count = activity
            .count
            .map(|count| format!(" count={count}"))
            .unwrap_or_default();
        // The copy's hash prefix, so a scenario can tell which copy merged.
        let copy = activity
            .hash_prefix
            .map(|copy| format!(" copy={copy}"))
            .unwrap_or_default();
        println!("activity: {:?}{count}{copy}", activity.kind);
    }
}
