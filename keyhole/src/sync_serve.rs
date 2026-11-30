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
//! vault's document id (`sync.doc`). The first run creates the document
//! (`--create`, writing a ticket for the other device) or joins one
//! (`--join`, waiting for that ticket); later runs reopen it.
//!
//! Nodes find each other over loopback through `--peers`, a directory both
//! devices share. Two sentinel files steer a run, so a scenario needs no
//! control channel: while `--lock-file` exists the vault is locked (no
//! engine attached, the mirror closed), and the run ends once `--stop-file`
//! exists. Edits are made between runs with keyhole's own verbs, which is
//! also what puts every run behind a close and reopen.
//!
//! A changed KDF setting the core says to adopt without asking is adopted
//! from the loop's save point, as a client's file-write funnel would; one
//! that waits for the user is left waiting.
//!
//! Output is one line per event, for scenarios to grep: `serve: …` for what
//! keyhole did, `activity: …` for the core's activity log, `status: …` and
//! `node: …`, `account: …` and `serve: roster …` whenever those change.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, bail};
use keys_ffi::{
    DeviceSyncKeys, SyncActivity, SyncDirs, SyncIdentityError, SyncIdentityStore, SyncNodeStatus,
    SyncPhase, SyncService, SyncStatusObserver, SyncVaultFileError, SyncVaultFileSnapshot,
    SyncVaultFiles, SyncVaultKeyError, SyncVaultKeyFactors, SyncVaultKeys, SyncVaultWanted,
    SyncVerbError, VaultSyncStatus,
};

use crate::Session;
use crate::account::ENROLMENT_FILE;
use crate::account::{DEVICE_SYNC_FILE, SECRET_FILE_MODE, read, write_secret};
use crate::account_net::unhex;
use crate::account_pair::{BLOB_DIR, DOC_DIR, NODE_IDENTITY_FILE};
use crate::pairing::hex;
use crate::sync_account::{
    AccountSetup, describe_account, make_device, roster_size, set_up as set_up_account,
};

/// The service's own directories, inside the device's.
const STATE_DIR: &str = "sync-state";
const TEMP_DIR: &str = "sync-temp";
/// The vault's document id, as the client's registry keeps it.
const DOC_FILE: &str = "sync.doc";
/// The id keyhole gives the one vault a device syncs.
const VAULT_ID: &str = "keyhole-vault";
/// How often a run looks at its sentinel files, saves what is owed and
/// reports a changed status.
const TICK: Duration = Duration::from_millis(100);
/// How long a joiner waits for the creator's ticket.
const TICKET_WAIT: Duration = Duration::from_secs(60);
/// What a file being written is called until it is whole.
const PARTIAL_SUFFIX: &str = ".partial";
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
}

/// One `sync-serve` run.
pub struct Serve {
    pub device: PathBuf,
    pub vault: PathBuf,
    pub peers: PathBuf,
    pub doc: DocSource,
    pub account: AccountSetup,
    pub lock_file: Option<PathBuf>,
    pub stop_file: PathBuf,
    /// Where the transport's own diagnostic log goes, if anywhere.
    pub diagnostic_log: Option<PathBuf>,
    pub password: String,
    pub keyfile: Option<Vec<u8>>,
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
    let dirs = SyncDirs {
        state_dir: dir_in(device, STATE_DIR)?,
        temp_dir: dir_in(device, TEMP_DIR)?,
        blob_dir: device.join(BLOB_DIR).to_string_lossy().into_owned(),
        doc_dir: device.join(DOC_DIR).to_string_lossy().into_owned(),
    };
    let service = SyncService::new_loopback(
        &dirs,
        serve.peers.clone(),
        Arc::new(Files(serve.vault.clone())),
        Arc::new(Keys {
            password: serve.password.as_bytes().to_vec(),
            keyfile: serve.keyfile.clone(),
        }),
        Arc::new(Identity(device.clone())),
        Arc::new(Printer),
    );
    set_up_account(&service, device, &serve.account).await?;

    let doc_file = device.join(DOC_FILE);
    let stored = if doc_file.exists() {
        Some(unhex(fs::read_to_string(&doc_file)?.trim())?)
    } else {
        None
    };
    match (&serve.doc, stored) {
        (DocSource::Stored { establish }, Some(doc)) => {
            service.set_desired(vec![wanted(Some(doc.clone()))]).await?;
            println!("serve: doc {}", hex(&doc));
            if *establish {
                service.establish(VAULT_ID.to_owned(), doc.clone()).await?;
                println!("serve: established");
            }
        }
        (DocSource::Stored { .. }, None) => bail!("no document yet: pass --create or --join"),
        (DocSource::Create(_) | DocSource::Join(_), Some(_)) => {
            bail!("the device already has a document for the vault")
        }
        (DocSource::Create(ticket_file), None) => {
            service.set_desired(Vec::new()).await?;
            let doc = service.create_doc(VAULT_ID.to_owned()).await?;
            write_whole(&doc_file, hex(&doc).as_bytes())?;
            println!("serve: doc {}", hex(&doc));
            let ticket = service.share_ticket(VAULT_ID.to_owned()).await?;
            write_whole(ticket_file, ticket.as_bytes())?;
            println!("serve: ticket written");
        }
        (DocSource::Join(ticket_file), None) => {
            service.set_desired(Vec::new()).await?;
            let ticket = wait_for_file(ticket_file).await?;
            let doc = service.join(VAULT_ID.to_owned(), ticket).await?;
            write_whole(&doc_file, hex(&doc).as_bytes())?;
            println!("serve: doc {}", hex(&doc));
        }
    }

    let result = serve_until_stopped(&serve, &service).await;
    service.shutdown().await;
    println!("serve: stopped");
    result
}

/// The run's loop: follow the lock file, save what the engine owes its
/// file (the client's save path, which a merge relies on), and report what
/// changed, until the stop file appears.
async fn serve_until_stopped(serve: &Serve, service: &SyncService) -> Result<()> {
    let mut session: Option<Session> = None;
    let mut last_status = String::new();
    let mut last_node = String::new();
    let mut last_account = String::new();
    let mut last_roster = None;
    let mut last_held = None;
    while !serve.stop_file.exists() {
        let locked = serve.lock_file.as_ref().is_some_and(|f| f.exists());
        match (&session, locked) {
            (None, false) => {
                let opened = Session::open(
                    &serve.vault,
                    &serve.password,
                    None,
                    None,
                    serve.keyfile.clone(),
                )
                .await?;
                service.attach_engine(
                    VAULT_ID.to_owned(),
                    Arc::clone(&opened.engine),
                    serve.vault.to_string_lossy().into_owned(),
                )?;
                session = Some(opened);
                println!("serve: unlocked");
            }
            (Some(_), true) => {
                service.detach_engine(VAULT_ID.to_owned())?;
                if let Some(closing) = session.take() {
                    closing.finish().await?;
                }
                println!("serve: locked");
            }
            _ => {}
        }
        if let Some(open) = &session
            && open.owes_write()?
        {
            open.save().await?;
            println!("serve: saved");
        }
        if session.is_some() {
            adopt_unasked(serve, service).await?;
        }
        if let Some(open) = &session {
            let held = open
                .engine
                .entries_with_parked_conflict()
                .map_err(|e| anyhow::anyhow!("entries_with_parked_conflict: {e:?}"))?
                .len();
            if last_held != Some(held) {
                println!("serve: held {held}");
                last_held = Some(held);
            }
        }
        let status = describe(&service.status(VAULT_ID.to_owned())?);
        if status != last_status {
            println!("status: {status}");
            last_status = status;
        }
        let node = describe_node(&service.node_status());
        if node != last_node {
            println!("node: {node}");
            last_node = node;
        }
        let account = describe_account(service);
        if account != last_account {
            println!("account: {account}");
            last_account = account;
        }
        let roster = roster_size(service);
        if roster != last_roster {
            if let Some(size) = roster {
                println!("serve: roster {size}");
            }
            last_roster = roster;
        }
        tokio::time::sleep(TICK).await;
    }
    if let Some(open) = session {
        service.detach_engine(VAULT_ID.to_owned())?;
        open.finish().await?;
    }
    Ok(())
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

fn wanted(doc: Option<Vec<u8>>) -> SyncVaultWanted {
    SyncVaultWanted {
        vault_id: VAULT_ID.to_owned(),
        doc_id: doc,
        enabled: true,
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
fn write_whole(path: &Path, bytes: &[u8]) -> Result<()> {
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

/// The vault's key factors, as this process was given them.
struct Keys {
    password: Vec<u8>,
    keyfile: Option<Vec<u8>>,
}

impl SyncVaultKeys for Keys {
    fn vault_key(&self, _vault_id: String) -> Result<SyncVaultKeyFactors, SyncVaultKeyError> {
        Ok(SyncVaultKeyFactors {
            password: self.password.clone(),
            keyfile: self.keyfile.clone(),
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

    fn store_node_secret(&self, secret: Vec<u8>) -> Result<(), SyncIdentityError> {
        write_secret(&self.0, NODE_IDENTITY_FILE, &secret).map_err(identity_failed)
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
