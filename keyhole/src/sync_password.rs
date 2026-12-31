//! A synced vault's master password in `sync-serve`, as a client changes it
//! and follows a change another device made (`keys_ffi::sync_password`).
//!
//! `--change-password <VAR>` changes it to what that environment variable
//! holds, once the run has taken its part: the new password is kept aside in
//! the device's directory, the account hears of it (`change_password`), the
//! vault file changes, and taking part again finishes it.
//! `--follow-password` asks for the account's password every so often
//! (`current_password`), and where it isn't the one the vault opens with here
//! says which devices have it: another device's change is followed by the same
//! steps, this device's own cut short is finished, and a file whose password
//! another app changed waits for the user, who passes it on with
//! `--pass-on-password`. With `--stop-changing <where>` the process ends there
//! and then, saving and closing nothing, as one killed does.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use keys_ffi::{DeviceVaultKey, SyncService, SyncVerbError};
use tokio::time::Instant;

use crate::Session;
use crate::account::{DEVICE_VAULT_FILE, read};
use crate::account_pair::device_keys;
use crate::pairing::hex;
use crate::sync_serve::{Keys, Serve, VAULT_ID, write_whole};

/// The new password, kept from before the account hears of it until the vault
/// file and the account agree.
const NEXT_PASSWORD_FILE: &str = "next-password";
/// How often `--follow-password` asks.
const FOLLOW_EVERY: Duration = Duration::from_secs(1);

/// The step of changing a vault's password a run is killed after.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum StopChanging {
    /// The new password is kept aside; the account hasn't heard of it.
    Aside,
    /// The account has it; the vault file still opens with the old one.
    Record,
    /// The vault file has changed; the run hasn't taken its part since.
    File,
}

/// What a run was asked about the vault's password.
#[derive(Default)]
pub struct PasswordArgs {
    /// Change it to this.
    pub change_to: Option<String>,
    /// Follow a change, asking every so often.
    pub follow: bool,
    /// Pass on a password another app gave the file.
    pub pass_on: bool,
    pub stop: Option<StopChanging>,
}

/// What a run has done about it.
#[derive(Default)]
pub(crate) struct Changing {
    asked: bool,
    /// The user has been asked about a password another app gave the file.
    told_outside: bool,
    /// When `--follow-password` last asked.
    followed_at: Option<Instant>,
}

/// What a step did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Changed {
    Nothing,
    /// The change may not have landed: ask again.
    AskAgain,
    /// The run should take its part again.
    TakePartAgain,
}

impl Changing {
    /// Does what comes next, once the run took its part and found whether the
    /// password `differs` from the account's.
    pub(crate) async fn step(
        &mut self,
        serve: &Serve,
        (service, keys): (&SyncService, &Keys),
        session: &mut Option<Session>,
        differs: bool,
    ) -> Result<Changed> {
        let (args, device) = (&serve.changing, &serve.device);
        let my_key = DeviceVaultKey::from_stored(read(device, DEVICE_VAULT_FILE)?)?;
        if !differs && let Some(aside) = kept_aside(device)? {
            fs::remove_file(next_password(device))?;
            if aside == keys.factors().password {
                println!("serve: password change finished");
            } else {
                println!("serve: a password change never reached the account");
            }
        }
        let to_change = args.change_to.as_ref().filter(|_| !self.asked && !differs);
        let Some(new) = to_change else {
            let due = self
                .followed_at
                .is_none_or(|at| at.elapsed() >= FOLLOW_EVERY);
            if !args.follow || !due {
                return Ok(Changed::Nothing);
            }
            self.followed_at = Some(Instant::now());
            return self
                .follow(args, device, (service, keys), session, my_key)
                .await;
        };
        let changed = change((service, keys), args, device, session, my_key, new).await?;
        self.asked = changed != Changed::AskAgain;
        Ok(changed)
    }

    async fn follow(
        &mut self,
        args: &PasswordArgs,
        device: &Path,
        (service, keys): (&SyncService, &Keys),
        session: &mut Option<Session>,
        my_key: Arc<DeviceVaultKey>,
    ) -> Result<Changed> {
        let taken = service
            .current_password(VAULT_ID.to_owned(), Arc::clone(&my_key))
            .await;
        let current = match taken {
            Ok(current) => current,
            Err(SyncVerbError::FleetUnread | SyncVerbError::MoveInFlight) => {
                return Ok(Changed::Nothing);
            }
            Err(error) => {
                println!("serve: asking for the password refused ({error:?})");
                return Ok(Changed::Nothing);
            }
        };
        let Some(password) = current.password else {
            return Ok(Changed::Nothing);
        };
        let password = String::from_utf8(password).context("a password that isn't UTF-8")?;
        let me = device_keys(device)?.device_id();
        let own = current.had_by.contains(&me);
        if own && kept_aside(device)?.as_ref() == Some(&password) {
            println!("serve: finishing a password change cut short");
            return change_file(args, service, keys, session, &password).await;
        }
        if own {
            if args.pass_on {
                let present = keys.factors().password.into_bytes();
                let passed_on = service
                    .change_password(VAULT_ID.to_owned(), present, my_key)
                    .await;
                if matches!(passed_on, Err(SyncVerbError::FleetUnread)) {
                    return Ok(Changed::Nothing);
                }
                passed_on?;
                println!("serve: passed the file's password on");
                return Ok(Changed::TakePartAgain);
            }
            if !std::mem::replace(&mut self.told_outside, true) {
                println!("serve: another app changed the file's password");
            }
            return Ok(Changed::Nothing);
        }
        let had_by: Vec<String> = current.had_by.iter().map(|id| hex(id)).collect();
        println!("serve: password changed by {}", had_by.join(","));
        change((service, keys), args, device, session, my_key, &password).await
    }
}

/// Changes the vault's password to `new`, chosen here or another device's:
/// keeps it aside, has the account hear of it, then changes the file.
async fn change(
    (service, keys): (&SyncService, &Keys),
    args: &PasswordArgs,
    device: &Path,
    session: &mut Option<Session>,
    my_key: Arc<DeviceVaultKey>,
    new: &str,
) -> Result<Changed> {
    keep_aside(device, new)?;
    stop_if(args, StopChanging::Aside);
    let asked = service
        .change_password(VAULT_ID.to_owned(), new.as_bytes().to_vec(), my_key)
        .await;
    match asked {
        Ok(()) => println!("serve: password changed in the account"),
        Err(SyncVerbError::PasswordRefused { reason }) => {
            fs::remove_file(next_password(device))?;
            println!("serve: changing the password refused ({reason:?})");
            return Ok(Changed::Nothing);
        }
        Err(_) => return Ok(Changed::AskAgain),
    }
    change_file(args, service, keys, session, new).await
}

/// Ends the process if the run is to be killed `here`: nothing is saved,
/// closed or shut down.
fn stop_if(args: &PasswordArgs, here: StopChanging) {
    if args.stop == Some(here) {
        println!("serve: killed after {here:?}");
        std::process::exit(0);
    }
}

/// Whose password a re-key brings, as far as this device can tell alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RekeysPassword {
    /// The one kept aside: this device chose it.
    ChosenHere,
    /// Not the one kept aside: the re-key overtook this device's change,
    /// which is let go once the vault is on the re-key's document.
    OvertookAChange,
    /// This device was changing nothing.
    NoChangeHere,
}

/// Whose `password` a re-key brings.
pub(crate) fn rekeys_password(device: &Path, password: &str) -> Result<RekeysPassword> {
    Ok(match kept_aside(device)? {
        Some(aside) if aside == password => RekeysPassword::ChosenHere,
        Some(_) => RekeysPassword::OvertookAChange,
        None => RekeysPassword::NoChangeHere,
    })
}

/// Changes the vault file to `new`, the engine detached first, and what the
/// key provider gives.
async fn change_file(
    args: &PasswordArgs,
    service: &SyncService,
    keys: &Keys,
    session: &mut Option<Session>,
    new: &str,
) -> Result<Changed> {
    stop_if(args, StopChanging::Record);
    service.detach_engine(VAULT_ID.to_owned())?;
    let open = session
        .take()
        .context("a password is changed only while the vault is unlocked")?;
    open.finish().await?;
    open.rekey(new.to_owned(), keys.factors().keyfile).await?;
    keys.change_password(new);
    println!("serve: file changed to the new password");
    stop_if(args, StopChanging::File);
    Ok(Changed::TakePartAgain)
}

fn next_password(device: &Path) -> PathBuf {
    device.join(NEXT_PASSWORD_FILE)
}

fn keep_aside(device: &Path, password: &str) -> Result<()> {
    write_whole(&next_password(device), password.as_bytes())
}

/// The new password kept aside, if a change is under way.
fn kept_aside(device: &Path) -> Result<Option<String>> {
    let path = next_password(device);
    if !path.exists() {
        return Ok(None);
    }
    Ok(Some(fs::read_to_string(path)?))
}

/// Lets a change go that a re-key overtook.
pub(crate) fn drop_aside(device: &Path) -> Result<()> {
    if kept_aside(device)?.is_some() {
        fs::remove_file(next_password(device))?;
    }
    Ok(())
}

/// Keeps aside the password a re-key is to change the vault to.
pub(crate) fn before_rekey(device: &Path, new: Option<&String>) -> Result<Option<Vec<u8>>> {
    new.map(|new| {
        keep_aside(device, new)?;
        Ok(new.clone().into_bytes())
    })
    .transpose()
}
