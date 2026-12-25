//! What the `account-*` verbs that run real nodes share: a device with its
//! keys and a node on the loopback interface, waiting for entries to sync,
//! and naming authors and devices in output.

use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use keys_ffi::keys_iroh_sync::{Identity, IrohNode, NodeConfig, bind_local_node_for_testing};
use keys_ffi::{
    DeviceSyncKeys, FleetEntryRecord, FleetKey, FleetReadResult, FleetRecordInput,
    PairingAccountKeys, PairingDeviceKeys, SignedVaultEpoch, fleet_entry_max_bytes,
    fleet_entry_to_fetch, next_statement_sequence, read_fleet,
};

use crate::pairing::hex;

/// How long a reader waits for a write to sync across. Everything is on the
/// loopback interface, so this is only reached when something is wrong.
pub(crate) const SYNC_WAIT: Duration = Duration::from_secs(30);
/// How often a reader looks again while waiting for a write.
pub(crate) const SYNC_POLL: Duration = Duration::from_millis(100);

/// A loopback node's files, removed when the run ends.
pub(crate) struct Scratch(PathBuf);

impl Scratch {
    pub(crate) fn new(name: &str) -> Result<Self> {
        let path =
            std::env::temp_dir().join(format!("keyhole-account-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&path)
            .with_context(|| format!("create scratch dir {}", path.display()))?;
        Ok(Self(path))
    }

    pub(crate) fn dir(&self, leaf: &str) -> String {
        self.0.join(leaf).to_string_lossy().into_owned()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What the device that signed a vault's epoch writes, in order: its own
/// secrets and the password, then the epoch.
pub(crate) fn signed_epoch_records(signed: SignedVaultEpoch) -> [FleetRecordInput; 3] {
    [
        FleetRecordInput::VaultSecrets {
            secrets: signed.my_secrets,
        },
        FleetRecordInput::VaultPassword {
            password: signed.password,
        },
        FleetRecordInput::VaultEpoch {
            vault_epoch: signed.vault_epoch,
        },
    ]
}

/// One device: its keys and a node on the loopback interface.
pub(crate) struct Device {
    pub(crate) name: &'static str,
    pub(crate) node: Arc<IrohNode>,
    identity: Identity,
    pub(crate) keys: Arc<PairingDeviceKeys>,
    pub(crate) sync_keys: Arc<DeviceSyncKeys>,
    pub(crate) author: Vec<u8>,
    scratch: Scratch,
}

impl Device {
    pub(crate) async fn start(name: &'static str) -> Result<Self> {
        let scratch = Scratch::new(name)?;
        let identity = Identity::generate();
        let node = bind(&identity, &scratch).await?;
        let author = unhex(&node.author_id().await?)?;
        let device = PairingDeviceKeys::generate()?;
        // As a client does: the signing key read back from its stored form.
        let sync_keys = DeviceSyncKeys::from_stored(device.sync_stored_form())?;
        Ok(Self {
            name,
            node,
            identity,
            keys: device,
            sync_keys,
            author,
            scratch,
        })
    }

    /// Quits and starts again as the same device with its stores, as a
    /// client relaunching: its node reopens `doc` from its own store.
    pub(crate) async fn relaunch(&mut self, doc: &str) -> Result<()> {
        self.node.shutdown().await?;
        self.node = bind(&self.identity, &self.scratch).await?;
        self.node.open_existing_doc(doc.to_owned()).await?;
        Ok(())
    }

    /// This device's enrolment in `account`, with its node's real ids.
    pub(crate) fn enrol(&self, account: &PairingAccountKeys) -> Result<Vec<u8>> {
        Ok(account.enrol_device(
            self.keys.clone(),
            self.node.pairing_endpoint_id(),
            self.author.clone(),
        )?)
    }

    /// Waits until this node holds `author`'s entry at `key` with `hash`.
    pub(crate) async fn wait_for_entry(
        &self,
        doc: &str,
        author: &[u8],
        key: &[u8],
        hash: &str,
    ) -> Result<()> {
        wait_for_entry(&self.node, self.name, doc, author, key, hash).await
    }
}

async fn bind(identity: &Identity, scratch: &Scratch) -> Result<Arc<IrohNode>> {
    Ok(bind_local_node_for_testing(NodeConfig {
        identity: identity.clone(),
        blob_dir: scratch.dir("blobs"),
        doc_dir: scratch.dir("docs"),
        relay_urls: Vec::new(),
    })
    .await?)
}

pub(crate) fn byte_len(bytes: &[u8]) -> u64 {
    u64::try_from(bytes.len()).expect("a slice's length fits in u64")
}

/// Who each author and device id belongs to, for output.
pub(crate) struct Names(Vec<(&'static str, Vec<u8>, Vec<u8>)>);

impl Names {
    /// Names for `(name, author id, device id)` triples.
    pub(crate) fn from_parts(parts: Vec<(&'static str, Vec<u8>, Vec<u8>)>) -> Self {
        Self(parts)
    }

    pub(crate) fn of(devices: &[&Device]) -> Self {
        Self(
            devices
                .iter()
                .map(|d| (d.name, d.author.clone(), d.keys.device_id()))
                .collect(),
        )
    }

    pub(crate) fn author(&self, author: &[u8]) -> &'static str {
        self.0
            .iter()
            .find(|(_, a, _)| a == author)
            .map_or("unknown", |(name, _, _)| name)
    }

    pub(crate) fn device(&self, device_id: &[u8]) -> &'static str {
        self.0
            .iter()
            .find(|(_, _, d)| d == device_id)
            .map_or("unknown", |(name, _, _)| name)
    }
}

/// A statement sequence from this machine's clock, as a client takes one.
pub(crate) fn sequence(previous: Option<u64>) -> Result<u64> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("the clock is before the Unix epoch")?;
    let now = u64::try_from(now.as_micros()).context("the clock is out of range")?;
    next_statement_sequence(previous, now).context("this place's sequences are used up")
}

pub(crate) fn unhex(text: &str) -> Result<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("not hex: {text}");
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).context("hex"))
        .collect()
}

// ─── the fleet document, as every account verb reads and writes it ─────────

/// The fleet document as one account sees it.
pub(crate) struct Fleet {
    pub(crate) identity: Vec<u8>,
    /// The account's recovery public key, which can replace the identity key.
    pub(crate) recovery: Vec<u8>,
    pub(crate) key: Arc<FleetKey>,
    pub(crate) doc: String,
}

/// An entry as written, to wait for on another node.
#[derive(Clone)]
pub(crate) struct Written {
    pub(crate) author: Vec<u8>,
    pub(crate) key: Vec<u8>,
    pub(crate) hash: String,
}

/// What a device carries between its fleet writes and reads: the last
/// sequence it used there, and what it kept from its last read.
#[derive(Default)]
pub(crate) struct FleetState {
    pub(crate) last_sequence: Cell<Option<u64>>,
    pub(crate) kept: RefCell<Vec<FleetEntryRecord>>,
}

impl FleetState {
    /// Seals `record` with `keys` for `fleet` at the next sequence and
    /// writes it on `node` under `author`.
    pub(crate) async fn write(
        &self,
        node: &IrohNode,
        author: &[u8],
        fleet: &Fleet,
        keys: &DeviceSyncKeys,
        record: FleetRecordInput,
    ) -> Result<Written> {
        let next = sequence(self.last_sequence.get())?;
        self.last_sequence.set(Some(next));
        let sealed = keys.seal_fleet_record(
            fleet.key.clone(),
            fleet.identity.clone(),
            unhex(&fleet.doc)?,
            next,
            record,
        )?;
        write_raw(node, author, fleet, sealed.key, sealed.value).await
    }

    /// The reader's contract: fetch every entry small enough to be a
    /// record, from any author, read them with what was kept last time, and
    /// keep what the read says to keep. One entry's failed fetch is that
    /// entry's.
    pub(crate) async fn read(
        &self,
        node: &IrohNode,
        who: &str,
        fleet: &Fleet,
        names: &Names,
    ) -> Result<FleetReadResult> {
        let mut entries = node.list_entries(fleet.doc.clone()).await?;
        entries.sort_by(|a, b| (&a.author, &a.key).cmp(&(&b.author, &b.key)));
        let mut found = Vec::new();
        for entry in entries {
            let author = unhex(&entry.author)?;
            if !fleet_entry_to_fetch(entry.size_bytes) {
                println!(
                    "{who}: ignored author={} reason=too-large",
                    names.author(&author)
                );
                continue;
            }
            match node
                .fetch_checked_blob(fleet.doc.clone(), entry.hash_hex, fleet_entry_max_bytes())
                .await
            {
                Ok(value) => found.push(FleetEntryRecord {
                    author,
                    key: entry.key,
                    value,
                }),
                Err(error) => println!(
                    "{who}: failed author={} error={error:#}",
                    names.author(&author)
                ),
            }
        }
        let kept = self.kept.borrow().clone();
        let read = read_fleet(
            fleet.identity.clone(),
            fleet.recovery.clone(),
            fleet.key.clone(),
            unhex(&fleet.doc)?,
            kept,
            found,
        )?;
        self.kept.replace(read.kept.clone());
        Ok(read)
    }
}

/// Writes `value` under `key` in `fleet` on `node`, as `author`.
pub(crate) async fn write_raw(
    node: &IrohNode,
    author: &[u8],
    fleet: &Fleet,
    key: Vec<u8>,
    value: Vec<u8>,
) -> Result<Written> {
    let hash = node
        .set_entry(fleet.doc.clone(), key.clone(), value)
        .await?;
    Ok(Written {
        author: author.to_vec(),
        key,
        hash,
    })
}

/// Waits until `node` holds every entry in `written`.
pub(crate) async fn wait_for_all(
    node: &IrohNode,
    who: &str,
    doc: &str,
    written: &[Written],
) -> Result<()> {
    for w in written {
        wait_for_entry(node, who, doc, &w.author, &w.key, &w.hash).await?;
    }
    Ok(())
}

/// Waits until `node` holds `author`'s entry at `key` with `hash`.
pub(crate) async fn wait_for_entry(
    node: &IrohNode,
    who: &str,
    doc: &str,
    author: &[u8],
    key: &[u8],
    hash: &str,
) -> Result<()> {
    let author = hex(author);
    let deadline = tokio::time::Instant::now() + SYNC_WAIT;
    loop {
        let entries = node.list_entries(doc.to_owned()).await?;
        if entries
            .iter()
            .any(|e| e.author == author && e.key == key && e.hash_hex == hash)
        {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            bail!(
                "{who}: an entry never synced across ({} entries here)",
                entries.len()
            );
        }
        tokio::time::sleep(SYNC_POLL).await;
    }
}
