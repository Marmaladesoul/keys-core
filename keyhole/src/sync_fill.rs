//! Growing an account by fiat, for the size limits' scenarios.
//!
//! `--fill-devices <n>` and `--fill-vaults <n>` write records the account's
//! keys sign until the read shows that many current devices and indexed
//! vaults: an enrolment for a made-up device (fresh keys; for its endpoint
//! and author ids, points no node uses: spare keys' Ed25519 halves),
//! and an epoch for a made-up vault on a document nobody syncs. They are
//! written as any record is, straight to the fleet document, so they pass
//! the account's limits, which only the verbs that add a device or a vault
//! check: that is how a scenario stands up an account already past them.
//! Each made-up device's id is kept in `fake-devices/<n>.id` in the device
//! directory, `n` counting from 0 the made-up devices ever made there, for
//! `--remove-device` to name.

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use keys_account::WriteAccess;
use keys_account::fleet::{FIRST_VAULT_EPOCH, FleetRecord, VaultEpoch};
use keys_ffi::{FleetRecordInput, PairingAccountKeys, PairingDeviceKeys, SyncService};
use keys_pairing::AccountKeys;
use keys_pairing::keys::{SIGNING_PUBLIC_KEY_BYTES, ed25519_half};
use keys_pairing::vault_seal::VaultFactors;

use crate::account::{ACCOUNT_FILE, make_secret_dir, read, write_secret};
use crate::account_net::{SYNC_POLL, SYNC_WAIT};
use crate::account_pair::enrolment_record;
use crate::pairing::hex;
use crate::sync_account::read_in_full;

/// Where the made-up devices' ids are kept, in the device directory.
pub const FAKE_DEVICES_DIR: &str = "fake-devices";

/// An Ed25519 public key no node holds the secret of: a spare device
/// signing key's Ed25519 half.
fn spare_point() -> Result<Vec<u8>> {
    let signing: [u8; SIGNING_PUBLIC_KEY_BYTES] = PairingDeviceKeys::generate()?
        .public_keys()
        .signing
        .try_into()
        .ok()
        .context("a signing key's length")?;
    Ok(ed25519_half(&signing).to_vec())
}

/// What a made-up vault's ids start with, so none is a real one's.
const FAKE_ID_MARK: u8 = 0xfa;
/// Marks a made-up id as a vault's, after [`FAKE_ID_MARK`].
const FAKE_VAULT_KIND: u8 = b'v';

/// The read's count of current devices and indexed vaults, once it is in
/// full.
fn counts(service: &SyncService) -> Option<(usize, usize)> {
    read_in_full(service)
        .then(|| service.account_status().read)
        .flatten()
        .map(|read| (read.devices.len(), read.vaults.len()))
}

/// Waits until the read, in full, says `done`.
async fn read_until(service: &SyncService, done: impl Fn(usize, usize) -> bool) -> Result<()> {
    let deadline = tokio::time::Instant::now() + SYNC_WAIT;
    loop {
        if let Some((devices, vaults)) = counts(service)
            && done(devices, vaults)
        {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            bail!("the fleet never showed {:?}", counts(service));
        }
        tokio::time::sleep(SYNC_POLL).await;
    }
}

/// The ids of the made-up vaults [`fill`] numbers 0 to `count - 1`: the
/// first `count` it made in an account that indexed no vault before its
/// fills (each fill numbers on from the vaults the account indexes).
pub fn filled_vaults(count: usize) -> impl Iterator<Item = Vec<u8>> {
    (0..count).map(|n| fake_id::<16>(FAKE_VAULT_KIND, n).to_vec())
}

/// An id of `N` bytes for the `n`th made-up thing of a `kind`.
fn fake_id<const N: usize>(kind: u8, n: usize) -> [u8; N] {
    let mut id = [FAKE_ID_MARK; N];
    id[1] = kind;
    id[N - 8..].copy_from_slice(&(n as u64).to_be_bytes());
    id
}

/// Fills the account the run's device is in, by fiat, to `devices` current
/// devices and `vaults` indexed vaults (each `None`: as it is).
pub async fn fill(
    service: &SyncService,
    dir: &Path,
    devices: Option<usize>,
    vaults: Option<usize>,
) -> Result<()> {
    read_until(service, |_, _| true).await?;
    let (have_devices, have_vaults) = counts(service).unwrap_or_default();
    let account = PairingAccountKeys::from_stored(read(dir, ACCOUNT_FILE)?)?;
    let fakes = dir.join(FAKE_DEVICES_DIR);
    if !fakes.exists() {
        make_secret_dir(&fakes)?;
    }
    let want_devices = devices.unwrap_or(have_devices);
    // Numbered by how many were ever made here, not by the count now, so a
    // fill after a removal names a new file rather than a current device's.
    let made = std::fs::read_dir(&fakes)?.count();
    for n in made..made + want_devices.saturating_sub(have_devices) {
        let device = PairingDeviceKeys::generate()?;
        let enrolment =
            account.enrol_device(Arc::clone(&device), spare_point()?, spare_point()?)?;
        service.write_fleet(enrolment_record(enrolment)).await?;
        write_secret(
            &fakes,
            &format!("{n}.id"),
            hex(&device.device_id()).as_bytes(),
        )?;
    }
    let want_vaults = vaults.unwrap_or(have_vaults);
    let signer = AccountKeys::from_stored(&read(dir, ACCOUNT_FILE)?)?;
    for n in have_vaults..want_vaults {
        // Signed by the core's own types: the seam reads a document from its
        // ticket, and a made-up one has none. Its secret is as made up, so
        // the epoch's word that a holder made it opens for nobody.
        let access = WriteAccess {
            doc_id: fake_id(b'd', n),
            secret: fake_id::<32>(b's', n).into(),
        };
        let epoch = VaultEpoch::sign(
            &signer,
            &fake_id(FAKE_VAULT_KIND, n),
            &access,
            FIRST_VAULT_EPOCH,
            &VaultFactors::mint()?,
            &[],
        );
        service
            .write_fleet(FleetRecordInput::VaultEpoch {
                vault_epoch: FleetRecord::VaultEpoch(epoch).encode()?,
            })
            .await?;
    }
    read_until(service, |d, v| d >= want_devices && v >= want_vaults).await?;
    let (devices, vaults) = counts(service).unwrap_or_default();
    println!("serve: filled devices={devices} vaults={vaults}");
    Ok(())
}
